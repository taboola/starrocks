// Copyright 2021-present StarRocks, Inc. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "connector/hive_connector.h"

#include <gtest/gtest.h>

#include <filesystem>

#include "cache/datacache.h"
#include "cache/disk_cache/test_cache_utils.h"
#include "cache/mem_cache/lrucache_engine.h"
#include "cache/mem_cache/page_cache.h"
#include "common/config.h"
#include "exec/pipeline/fragment_context.h"
#include "exprs/runtime_filter_bank.h"
#include "fs/credential/cloud_configuration_factory.h"
#include "runtime/descriptor_helper.h"
#include "runtime/descriptors.h"
#include "runtime/exec_env.h"
#include "runtime/runtime_state.h"
#include "testutil/assert.h"

namespace starrocks::connector {

class HiveConnectorTest : public ::testing::Test {
public:
    void SetUp() override { _exec_env = ExecEnv::GetInstance(); }

protected:
    ExecEnv* _exec_env = nullptr;
};

// Test HiveConnector type
TEST_F(HiveConnectorTest, test_connector_type) {
    HiveConnector connector;
    EXPECT_EQ(connector.connector_type(), ConnectorType::HIVE);
}

// Test HiveDataSourceProvider creates data source
TEST_F(HiveConnectorTest, test_create_data_source) {
    THdfsScanNode hdfs_scan_node;
    HiveDataSourceProvider provider(nullptr, hdfs_scan_node);

    TScanRange scan_range;
    scan_range.__set_hdfs_scan_range(THdfsScanRange());

    auto data_source = provider.create_data_source(scan_range);
    EXPECT_NE(data_source, nullptr);
    EXPECT_EQ(data_source->name(), "HiveDataSource");
}

// Test open with no data (file_length = 0) - covers early return path
TEST_F(HiveConnectorTest, test_open_no_data) {
    THdfsScanNode hdfs_scan_node;
    hdfs_scan_node.__set_tuple_id(0);
    HiveDataSourceProvider provider(nullptr, hdfs_scan_node);

    THdfsScanRange hdfs_scan_range;
    hdfs_scan_range.file_length = 0; // Triggers early return before _check_all_slots_nullable

    auto data_source = std::make_unique<HiveDataSource>(&provider, hdfs_scan_range);

    TUniqueId fragment_id;
    TQueryOptions query_options;
    TQueryGlobals query_globals;
    auto runtime_state = std::make_shared<RuntimeState>(fragment_id, query_options, query_globals, _exec_env);
    TUniqueId id;
    runtime_state->init_mem_trackers(id);

    auto status = data_source->open(runtime_state.get());
    EXPECT_TRUE(status.ok());
}

// Test bucket properties constructor
TEST_F(HiveConnectorTest, test_bucket_properties) {
    THdfsScanNode hdfs_scan_node;
    hdfs_scan_node.__isset.bucket_properties = true;

    HiveDataSourceProvider provider(nullptr, hdfs_scan_node);

    TScanRange scan_range;
    scan_range.__set_hdfs_scan_range(THdfsScanRange());

    auto data_source = provider.create_data_source(scan_range);
    EXPECT_NE(data_source, nullptr);
}

// Test extended column index
TEST_F(HiveConnectorTest, test_extended_column_index) {
    THdfsScanNode hdfs_scan_node;
    hdfs_scan_node.__isset.extended_slot_ids = true;
    hdfs_scan_node.extended_slot_ids = {10, 20, 30};

    HiveDataSourceProvider provider(nullptr, hdfs_scan_node);

    THdfsScanRange hdfs_scan_range;
    auto data_source = std::make_unique<HiveDataSource>(&provider, hdfs_scan_range);

    EXPECT_EQ(data_source->extended_column_index(10), 0);
    EXPECT_EQ(data_source->extended_column_index(20), 1);
    EXPECT_EQ(data_source->extended_column_index(30), 2);
    EXPECT_EQ(data_source->extended_column_index(99), -1); // Not found
}

// Test scan_range_indicate_const_column_index
TEST_F(HiveConnectorTest, test_scan_range_indicate_const_column_index) {
    THdfsScanNode hdfs_scan_node;

    HiveDataSourceProvider provider(nullptr, hdfs_scan_node);

    THdfsScanRange hdfs_scan_range;
    hdfs_scan_range.__isset.identity_partition_slot_ids = true;
    hdfs_scan_range.identity_partition_slot_ids = {5, 10, 15};

    auto data_source = std::make_unique<HiveDataSource>(&provider, hdfs_scan_range);

    EXPECT_EQ(data_source->scan_range_indicate_const_column_index(5), 0);
    EXPECT_EQ(data_source->scan_range_indicate_const_column_index(10), 1);
    EXPECT_EQ(data_source->scan_range_indicate_const_column_index(15), 2);
    EXPECT_EQ(data_source->scan_range_indicate_const_column_index(99), -1); // Not found
}

#ifdef WITH_STARCACHE
// The block cache and the page cache are both available, and every session switch is on.
class HiveConnectorCacheTest : public HiveConnectorTest {
public:
    void SetUp() override {
        HiveConnectorTest::SetUp();
        _prev_block_cache = DataCache::GetInstance()->_block_cache;
        _prev_page_cache = DataCache::GetInstance()->page_cache_ptr();
        _prev_disable_page_cache = config::disable_storage_page_cache;

        _set_available_block_cache();
        ASSERT_OK(_mem_cache.init({.mem_space_size = 10 * MB}));
        DataCache::GetInstance()->set_page_cache(std::make_shared<StoragePageCache>(&_mem_cache));
        config::disable_storage_page_cache = false;
        _fragment_context.set_pred_tree_params({true, true});
    }

    void TearDown() override {
        _close_scan();
        DataCache::GetInstance()->set_block_cache(_prev_block_cache);
        DataCache::GetInstance()->set_page_cache(_prev_page_cache);
        config::disable_storage_page_cache = _prev_disable_page_cache;
        std::filesystem::remove_all("./block_disk_cache");
    }

protected:
    // The block cache is available only with a disk quota.
    static void _set_available_block_cache() {
        DataCache::GetInstance()->set_block_cache(TestCacheUtils::create_cache(
                TestCacheUtils::create_simple_options(config::datacache_block_size, 0, 50 * MB)));
        ASSERT_TRUE(BlockCache::instance()->available());
    }

    // The scanned file does not exist: open() sets the cache options before it reads the file.
    Status _open_scan(const std::map<std::string, std::string>& cloud_properties, bool cache_select = false) {
        _close_scan();

        TQueryOptions query_options;
        query_options.__set_enable_scan_datacache(true);
        query_options.__set_enable_populate_datacache(true);
        query_options.__set_enable_datacache_async_populate_mode(true);
        query_options.__set_enable_datacache_io_adaptor(true);
        query_options.__set_enable_file_metacache(true);
        query_options.__set_enable_file_pagecache(true);
        query_options.__set_enable_cache_select(cache_select);
        _runtime_state = std::make_shared<RuntimeState>(TUniqueId(), query_options, TQueryGlobals(), _exec_env);
        _runtime_state->init_mem_trackers(TUniqueId());
        _runtime_state->set_fragment_ctx(&_fragment_context);

        TDescriptorTableBuilder desc_tbl_builder;
        TTupleDescriptorBuilder tuple_desc_builder;
        tuple_desc_builder.add_slot(TSlotDescriptorBuilder().type(TYPE_INT).column_name("c1").nullable(true).build());
        tuple_desc_builder.build(&desc_tbl_builder);
        DescriptorTbl* desc_tbl = nullptr;
        RETURN_IF_ERROR(DescriptorTbl::create(_runtime_state.get(), &_pool, desc_tbl_builder.desc_tbl(), &desc_tbl,
                                              config::vector_chunk_size));
        desc_tbl->get_tuple_descriptor(0)->set_table_desc(
                _pool.add(new IcebergTableDescriptor(TTableDescriptor(), &_pool)));
        _runtime_state->set_desc_tbl(desc_tbl);

        TCloudConfiguration cloud_configuration;
        cloud_configuration.__set_cloud_type(TCloudType::AWS);
        cloud_configuration.__set_cloud_properties(cloud_properties);
        THdfsScanNode hdfs_scan_node;
        hdfs_scan_node.__set_tuple_id(0);
        hdfs_scan_node.__set_cloud_configuration(cloud_configuration);
        _provider = std::make_unique<HiveDataSourceProvider>(nullptr, hdfs_scan_node);

        THdfsScanRange hdfs_scan_range;
        hdfs_scan_range.__set_full_path(_missing_file);
        hdfs_scan_range.__set_file_length(10);
        hdfs_scan_range.__set_length(10);
        hdfs_scan_range.__set_file_format(THdfsFileFormat::PARQUET);
        _data_source = std::make_unique<HiveDataSource>(_provider.get(), hdfs_scan_range);
        _data_source->set_runtime_profile(&_profile);
        _data_source->set_runtime_filters(&_runtime_filters);
        return _data_source->open(_runtime_state.get());
    }

    void _close_scan() {
        if (_data_source != nullptr) {
            _data_source->close(_runtime_state.get());
            _data_source.reset();
        }
    }

    const std::string _missing_file = "./hive_connector_test_missing.parquet";
    const std::map<std::string, std::string> _sse_c_properties = {
            {AWS_S3_SSE_TYPE, AWS_S3_SSE_TYPE_SSE_C}, {AWS_S3_SSE_KEY, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="}};

    std::shared_ptr<BlockCache> _prev_block_cache;
    std::shared_ptr<StoragePageCache> _prev_page_cache;
    bool _prev_disable_page_cache = false;
    LRUCacheEngine _mem_cache;

    ObjectPool _pool;
    RuntimeProfile _profile{"test"};
    RuntimeFilterProbeCollector _runtime_filters;
    pipeline::FragmentContext _fragment_context;
    std::shared_ptr<RuntimeState> _runtime_state;
    std::unique_ptr<HiveDataSourceProvider> _provider;
    std::unique_ptr<HiveDataSource> _data_source;
};

TEST_F(HiveConnectorCacheTest, test_ordinary_scan_uses_caches) {
    for (const auto& properties : std::vector<std::map<std::string, std::string>>{{}, {{AWS_S3_SSE_TYPE, "none"}}}) {
        // open() fails on the missing file, after it has set the options.
        (void)_open_scan(properties);
        const auto& ctx = _data_source->_scanner_ctx;
        EXPECT_EQ(ctx.file_path, _missing_file);
        EXPECT_TRUE(ctx.datacache_options.enable_datacache);
        EXPECT_FALSE(ctx.datacache_options.enable_cache_select);
        EXPECT_TRUE(ctx.datacache_options.enable_populate_datacache);
        EXPECT_TRUE(ctx.datacache_options.enable_datacache_async_populate_mode);
        EXPECT_TRUE(ctx.datacache_options.enable_datacache_io_adaptor);
        EXPECT_TRUE(ctx.options.use_file_metacache);
        EXPECT_TRUE(ctx.options.use_file_pagecache);
    }
}

TEST_F(HiveConnectorCacheTest, test_sse_c_scan_skips_caches) {
    // A request for SSE-C counts without a key, too.
    for (const auto& properties :
         std::vector<std::map<std::string, std::string>>{_sse_c_properties, {{AWS_S3_SSE_TYPE, " SSE-C "}}}) {
        for (const bool block_cache_available : {true, false}) {
            if (!block_cache_available) {
                DataCache::GetInstance()->set_block_cache(std::make_shared<BlockCache>());
                ASSERT_FALSE(BlockCache::instance()->available());
            }
            (void)_open_scan(properties);
            const auto& ctx = _data_source->_scanner_ctx;
            EXPECT_EQ(ctx.file_path, _missing_file);
            EXPECT_FALSE(ctx.datacache_options.enable_datacache);
            EXPECT_FALSE(ctx.datacache_options.enable_cache_select);
            EXPECT_FALSE(ctx.datacache_options.enable_populate_datacache);
            EXPECT_FALSE(ctx.datacache_options.enable_datacache_async_populate_mode);
            EXPECT_FALSE(ctx.options.use_file_metacache);
            EXPECT_FALSE(ctx.options.use_file_pagecache);
        }
        _set_available_block_cache();
    }
}

TEST_F(HiveConnectorCacheTest, test_cache_select) {
    (void)_open_scan({}, true);
    EXPECT_TRUE(_data_source->_scanner_ctx.datacache_options.enable_cache_select);
    EXPECT_FALSE(_data_source->_no_more_chunks);

    ASSERT_OK(_open_scan(_sse_c_properties, true));
    EXPECT_FALSE(_data_source->_scanner_ctx.datacache_options.enable_datacache);
    EXPECT_FALSE(_data_source->_scanner_ctx.datacache_options.enable_cache_select);
    EXPECT_FALSE(_data_source->_scanner_ctx.options.use_file_metacache);
    EXPECT_FALSE(_data_source->_scanner_ctx.options.use_file_pagecache);
    ChunkPtr chunk;
    EXPECT_TRUE(_data_source->get_next(_runtime_state.get(), &chunk).is_end_of_file());
}

#endif // WITH_STARCACHE

} // namespace starrocks::connector
