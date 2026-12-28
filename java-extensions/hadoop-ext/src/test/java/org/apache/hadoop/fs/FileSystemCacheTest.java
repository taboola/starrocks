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

package org.apache.hadoop.fs;

import com.starrocks.connector.hadoop.HadoopExt;
import org.apache.hadoop.conf.Configuration;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;

public class FileSystemCacheTest {

    private static FileSystem get(String cloudConfiguration) throws IOException {
        Configuration conf = new Configuration();
        conf.set(HadoopExt.HADOOP_CLOUD_CONFIGURATION_STRING, cloudConfiguration);
        return FileSystem.get(URI.create("file:///"), conf);
    }

    // Catalogs with different keys, and a catalog before and after a key change, must not share a FileSystem.
    @Test
    public void testCacheKeyedByCloudConfiguration() throws IOException {
        Assertions.assertSame(get("key-a"), get("key-a"));
        Assertions.assertNotSame(get("key-a"), get("key-b"));
    }
}
