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

package com.starrocks.connector.iceberg;

import org.apache.hadoop.conf.Configuration;
import org.apache.iceberg.Table;
import org.apache.iceberg.hadoop.HadoopFileIO;
import org.apache.iceberg.inmemory.InMemoryFileIO;
import org.apache.iceberg.io.FileIO;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

public class TableFileIOCacheTest {

    private static final UUID TABLE_UUID = UUID.randomUUID();
    private static final String KEY_A =
            Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));
    private static final String KEY_B =
            Base64.getEncoder().encodeToString("abcdef0123456789abcdef0123456789".getBytes(StandardCharsets.UTF_8));

    private final TableFileIOCache cache = new TableFileIOCache(600, 10);

    private static Table table(Map<String, String> properties) {
        HadoopFileIO fileIO = new HadoopFileIO(new Configuration());
        fileIO.initialize(properties);
        return table(fileIO);
    }

    private static Table table(FileIO fileIO) {
        return (Table) Proxy.newProxyInstance(Table.class.getClassLoader(), new Class<?>[] {Table.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "name" -> "db.tbl";
                    case "uuid" -> TABLE_UUID;
                    case "io" -> fileIO;
                    default -> throw new UnsupportedOperationException(method.getName());
                });
    }

    // The declared MD5 stays the same unless a test says otherwise: a server can override s3.sse.key only.
    private FileIO get(String sseType, String key, String sessionToken) {
        return get(sseType, key, "md5-a", sessionToken);
    }

    private FileIO get(String sseType, String key, String md5, String sessionToken) {
        return cache.get(table(Map.of("s3.sse.type", sseType, "s3.sse.key", key, "s3.sse.md5", md5,
                "s3.session-token", sessionToken)));
    }

    @Test
    public void testFileIOReusedForTheSameSseCKey() {
        // Vended session keys change on every load and must not defeat the cache.
        Assertions.assertSame(get("custom", KEY_A, "token-a"), get("custom", KEY_A, "token-b"));
    }

    @Test
    public void testChangedSseCKeyGetsNewFileIO() {
        FileIO first = get("custom", KEY_A, "token");

        Assertions.assertNotSame(first, get("custom", KEY_B, "token"));
        Assertions.assertSame(first, get("custom", KEY_A, "token"));
    }

    @Test
    public void testCorrectedMd5GetsNewFileIO() {
        FileIO first = get("custom", KEY_A, "md5-a", "token");
        FileIO inherited = get("custom", KEY_B, "md5-a", "token");
        FileIO corrected = get("custom", KEY_B, "md5-b", "token");

        Assertions.assertNotSame(first, inherited);
        Assertions.assertNotSame(inherited, corrected);
        Assertions.assertNotSame(first, corrected);
        Assertions.assertSame(corrected, get("custom", KEY_B, "md5-b", "token"));
    }

    @Test
    public void testChangedSseTypeGetsNewFileIO() {
        FileIO custom = get("custom", KEY_A, "token");
        FileIO none = get("none", KEY_A, "token");

        Assertions.assertNotSame(custom, none);
        Assertions.assertNotSame(none, get("custom", KEY_A, "token"));
    }

    // InMemoryFileIO does not implement the optional FileIO.properties().
    @Test
    public void testFileIOReusedWithoutProperties() {
        FileIO first = new InMemoryFileIO();

        Assertions.assertSame(first, cache.get(table(first)));
        Assertions.assertSame(first, cache.get(table(new InMemoryFileIO())));
    }

    @Test
    public void testSseTypeWithoutKey() {
        Assertions.assertSame(cache.get(table(Map.of("s3.sse.type", "kms"))),
                cache.get(table(Map.of("s3.sse.type", "kms"))));
    }

    @Test
    public void testFileIOReusedWithoutSseType() {
        Assertions.assertSame(cache.get(table(Map.of())), cache.get(table(Map.of("s3.session-token", "token"))));
    }
}
