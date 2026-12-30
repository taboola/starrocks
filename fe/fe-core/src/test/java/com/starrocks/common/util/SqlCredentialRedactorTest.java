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

package com.starrocks.common.util;

import com.starrocks.catalog.Function;
import com.starrocks.catalog.FunctionSet;
import com.starrocks.catalog.TableFunction;
import com.starrocks.qe.ConnectContext;
import com.starrocks.qe.SessionVariable;
import com.starrocks.sql.parser.CaseInsensitiveStream;
import com.starrocks.sql.parser.SqlParser;
import com.starrocks.sql.parser.StarRocksLexer;
import org.antlr.v4.runtime.CharStreams;
import org.antlr.v4.runtime.Token;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

public class SqlCredentialRedactorTest {
    private static final String SECRET = "Zq7Xw9Kv3Jm5Ry1D";
    private static final String OTHER_SECRET = "Hy2Nf6Tb4Gd8Lc0S";

    // Every statement form that carries a secret.
    private static final List<String> STATEMENTS_WITH_SECRET = Stream.of(
            "ALTER CATALOG c SET (\"aws.s3.secret_key\" = \"%1$s\")",
            "CREATE EXTERNAL CATALOG c PROPERTIES (\"type\" = \"hive\", \"aws.s3.access_key\" = \"%1$s\", "
                    + "\"aws.s3.secret_key\" = \"%2$s\")",
            "SELECT * FROM FILES(\"path\" = \"s3://bucket/a.parquet\", \"format\" = \"parquet\", "
                    + "\"aws.s3.sse.customer_key\" = '%1$s')",
            "INSERT INTO FILES(\"path\" = \"s3://bucket/out/\", \"format\" = \"parquet\", "
                    + "\"aws.s3.secret_key\" = \"%1$s\") SELECT * FROM t",
            "LOAD LABEL db.label1 (DATA INFILE(\"hdfs://host:9000/f\") INTO TABLE t) "
                    + "WITH BROKER (\"username\" = \"u\", \"password\" = \"%1$s\")",
            "CREATE ROUTINE LOAD db.job ON t PROPERTIES (\"format\" = \"json\") "
                    + "FROM KAFKA (\"kafka_topic\" = \"topic\", \"property.sasl.password\" = \"%1$s\")",
            "CREATE STORAGE VOLUME v TYPE = S3 LOCATIONS = (\"s3://bucket/p\") "
                    + "PROPERTIES (\"aws.s3.secret_key\" = \"%1$s\")",
            "CREATE USER u IDENTIFIED BY '%1$s'",
            "CREATE USER u IDENTIFIED BY PASSWORD '*%1$s'",
            "CREATE USER u IDENTIFIED WITH mysql_native_password BY \"%1$s\"",
            "CREATE USER u IDENTIFIED WITH 'mysql_native_password' AS '*%1$s'",
            "ALTER USER 'u'@'%%' IDENTIFIED BY '%1$s'",
            "ALTER USER u IDENTIFIED BY PASSWORD '*%1$s'",
            "ALTER USER u IDENTIFIED WITH mysql_native_password BY '%1$s'",
            "ALTER USER u IDENTIFIED WITH mysql_native_password AS '*%1$s'",
            "SET PASSWORD = '%1$s'",
            "SET PASSWORD = PASSWORD('%1$s')",
            "SET PASSWORD FOR 'test'@'%%' = '%1$s'",
            "SET PASSWORD FOR 'test'@'%%' = PASSWORD('%1$s')",
            "SET query_timeout = 5, PASSWORD = PASSWORD('%1$s')",
            "SET PASSWORD = '%1$s', PASSWORD FOR u = '%2$s'")
            .map(statement -> String.format(statement, SECRET, OTHER_SECRET))
            .collect(Collectors.toList());

    // What the parser skips between two tokens.
    private static final List<String> FILLERS =
            List.of("/* c */", "/* a, 'b' = \"c\" */", "/*+ h */", "-- c\n", "\n", "\t");

    @Test
    public void testRedactAwsCredentials() {
        String sql = "select * from FILES(\n" +
                "        \"path\" = \"s3://chaoyli/people.parquet\",\n" +
                "        \"format\" = \"parquet\"\n" +
                "        \"aws.s3.access_key\" = \"AKIA3NNAD3JMMNRBH\",\n" +
                "        \"aws.s3.secret_key\" = \"KnJRWyHrQP0aN4B8Wo3X5hlcIIhU9q+Zxc\",\n" +
                "        \"aws.s3.region\" = \"us-east-1\"\n" +
                ")";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("AKIA3NNAD3JMMNRBH"), "Access key should be redacted");
        Assertions.assertFalse(redacted.contains("KnJRWyHrQP0aN4B8Wo3X5hlcIIhU9q+Zxc"), "Secret key should be redacted");
        Assertions.assertTrue(redacted.contains("us-east-1"), "Non-sensitive values should remain");
        Assertions.assertTrue(redacted.contains("***"), "Should contain redacted marker");
    }

    @Test
    public void testRedactFilesCredentialScenarios() {
        // Case 1: INSERT INTO ... SELECT FROM FILES(...)
        String insertSelectSql = "INSERT INTO t0 SELECT * FROM FILES(\n" +
                "        \"path\" = \"s3://bucket/data.parquet\",\n" +
                "        \"format\" = \"parquet\",\n" +
                "        \"aws.s3.access_key\" = \"AKIA_INSERT_SOURCE\",\n" +
                "        \"aws.s3.secret_key\" = \"SOURCE_SECRET\"\n" +
                ")";
        String insertSelectRedacted = SqlCredentialRedactor.redact(insertSelectSql);
        String insertSelectExpected = "INSERT INTO t0 SELECT * FROM FILES(\n" +
                "        \"path\" = \"s3://bucket/data.parquet\",\n" +
                "        \"format\" = \"parquet\",\n" +
                "        \"aws.s3.access_key\" = ***,\n" +
                "        \"aws.s3.secret_key\" = ***\n" +
                ")";
        Assertions.assertEquals(insertSelectExpected, insertSelectRedacted);

        // Case 2: INSERT INTO FILES(...) SELECT ...
        String insertIntoFilesSql = "INSERT INTO FILES(\n" +
                "        \"path\" = \"s3://bucket/output/\",\n" +
                "        \"format\" = \"parquet\",\n" +
                "        \"aws.s3.access_key\" = \"AKIA_INSERT_TARGET\",\n" +
                "        \"aws.s3.secret_key\" = \"TARGET_SECRET\"\n" +
                ")\n" +
                "SELECT 1";
        String insertIntoFilesRedacted = SqlCredentialRedactor.redact(insertIntoFilesSql);
        Assertions.assertFalse(insertIntoFilesRedacted.contains("AKIA_INSERT_TARGET"),
                "FILES target access key should be redacted");
        Assertions.assertFalse(insertIntoFilesRedacted.contains("TARGET_SECRET"),
                "FILES target secret key should be redacted");
        Assertions.assertTrue(insertIntoFilesRedacted.contains("***"), "Should contain redacted marker");
    }

    @Test
    public void testMayNeedCredentialRedactionScenarios() {
        // Case 1: null/empty/plain SQL should be skipped.
        Assertions.assertFalse(SqlCredentialRedactor.mayNeedCredentialRedaction(null));
        Assertions.assertFalse(SqlCredentialRedactor.mayNeedCredentialRedaction(""));
        Assertions.assertFalse(SqlCredentialRedactor.mayNeedCredentialRedaction("SELECT 1"));
        Assertions.assertFalse(SqlCredentialRedactor.mayNeedCredentialRedaction("SELECT * FROM t0 WHERE id = 1"));

        // Case 2: direct credential markers should be detected.
        Assertions.assertTrue(SqlCredentialRedactor.mayNeedCredentialRedaction(
                "\"aws.s3.secret_key\" = \"x\""));
        Assertions.assertTrue(SqlCredentialRedactor.mayNeedCredentialRedaction(
                "CREATE USER u IDENTIFIED BY 'secret'"));
        Assertions.assertTrue(SqlCredentialRedactor.mayNeedCredentialRedaction(
                "SET PASSWORD FOR u = PASSWORD('p')"));

        // Case 3: whitespace variations in IDENTIFIED clauses should be detected.
        Assertions.assertTrue(SqlCredentialRedactor.mayNeedCredentialRedaction(
                "CREATE USER u IDENTIFIED\nBY 'secret'"));
        Assertions.assertTrue(SqlCredentialRedactor.mayNeedCredentialRedaction(
                "CREATE USER u IDENTIFIED\t BY 'secret'"));
        Assertions.assertTrue(SqlCredentialRedactor.mayNeedCredentialRedaction(
                "ALTER USER u IDENTIFIED\n  WITH mysql_native_password BY 'x'"));
        Assertions.assertTrue(SqlCredentialRedactor.mayNeedCredentialRedaction(
                "SET\n PASSWORD FOR u = PASSWORD('p')"));
    }

    @Test
    public void testRedactAzureCredentials() {
        String sql = "CREATE EXTERNAL TABLE test (\n" +
                "    id INT\n" +
                ") ENGINE=file\n" +
                "PROPERTIES (\n" +
                "    \"path\" = \"abfs://container@account.dfs.core.windows.net/path\",\n" +
                "    \"azure.blob.shared_key\" = \"base64encodedkey==\",\n" +
                "    \"azure.blob.oauth2_client_secret\" = \"abcdefg\",\n" +
                "    \"azure.blob.sas_token\" = \"?sv=2020-08-04&ss=bfqt&srt=sco&sp=rwdlacupx\"\n" +
                ")";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("base64encodedkey=="), "Shared key should be redacted");
        Assertions.assertFalse(redacted.contains("abcdefg"), "oauth2_client_secret should be redacted");
        Assertions.assertFalse(redacted.contains("sv=2020-08-04"), "SAS token should be redacted");
        Assertions.assertTrue(redacted.contains("abfs://container@account.dfs.core.windows.net/path"), "Path should remain");
    }

    @Test
    public void testRedactAzureOAuth2ClientId() {
        String sql = "select * from FILES(\n" +
                "    \"path\" = \"abfs://container@account.dfs.core.windows.net/path\",\n" +
                "    \"format\" = \"parquet\",\n" +
                "    \"azure.adls2.oauth2_client_id\" = \"fab0d1b8-3af6-4e75-b934-a6f7f93dedd7\",\n" +
                "    \"azure.adls2.oauth2_client_secret\" = \"DevId_A08-MpqyRQGByA5\",\n" +
                "    \"azure.adls2.oauth2_client_endpoint\" = \"https://login.microsoftonline.com/tenant-id/oauth2/token\"\n" +
                ")";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("fab0d1b8-3af6-4e75-b934-a6f7f93dedd7"),
                "OAuth2 client_id should be redacted");
        Assertions.assertFalse(redacted.contains("DevId_A08-MpqyRQGByA5"),
                "OAuth2 client_secret should be redacted");
        Assertions.assertTrue(redacted.contains("oauth2_client_endpoint"),
                "oauth2_client_endpoint key should remain");
        Assertions.assertTrue(redacted.contains("https://login.microsoftonline.com"),
                "OAuth endpoint URL (non-credential) should remain");
        Assertions.assertTrue(redacted.contains("***"), "Should contain redacted marker");
    }

    @Test
    public void testRedactAzureBlobOAuth2ClientId() {
        String sql = "select * from FILES(\n" +
                "    \"path\" = \"abfs://container@blobaccount.dfs.core.windows.net/path\",\n" +
                "    \"format\" = \"parquet\",\n" +
                "    \"azure.blob.oauth2_client_id\" = \"11111111-2222-3333-4444-555555555555\",\n" +
                "    \"azure.blob.oauth2_client_secret\" = \"BlobSecret123!\",\n" +
                "    \"azure.blob.oauth2_client_endpoint\" = " +
                "        \"https://login.microsoftonline.com/blob-tenant/oauth2/token\"\n" +
                ")";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("11111111-2222-3333-4444-555555555555"),
                "Azure Blob OAuth2 client_id should be redacted");
        Assertions.assertFalse(redacted.contains("BlobSecret123!"),
                "Azure Blob OAuth2 client_secret should be redacted");
        Assertions.assertTrue(redacted.contains("oauth2_client_endpoint"),
                "Azure Blob oauth2_client_endpoint key should remain");
        Assertions.assertTrue(redacted.contains("https://login.microsoftonline.com"),
                "Azure Blob OAuth endpoint URL (non-credential) should remain");
        Assertions.assertTrue(redacted.contains("***"), "Should contain redacted marker");
    }

    @Test
    public void testRedactAzureAdls1OAuth2ClientId() {
        String sql = "select * from FILES(\n" +
                "    \"path\" = \"abfs://container@adls1account.dfs.core.windows.net/path\",\n" +
                "    \"format\" = \"parquet\",\n" +
                "    \"azure.adls1.oauth2_client_id\" = \"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\",\n" +
                "    \"azure.adls1.oauth2_credential\" = \"Adls1Secret456!\",\n" +
                "    \"azure.adls1.oauth2_client_endpoint\" = " +
                "        \"https://login.microsoftonline.com/adls1-tenant/oauth2/token\"\n" +
                ")";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                "Azure ADLS1 OAuth2 client_id should be redacted");
        Assertions.assertFalse(redacted.contains("Adls1Secret456!"),
                "Azure ADLS1 OAuth2 credential should be redacted");
        Assertions.assertTrue(redacted.contains("oauth2_client_endpoint"),
                "Azure ADLS1 oauth2_client_endpoint key should remain");
        Assertions.assertTrue(redacted.contains("https://login.microsoftonline.com"),
                "Azure ADLS1 OAuth endpoint URL (non-credential) should remain");
        Assertions.assertTrue(redacted.contains("***"), "Should contain redacted marker");
    }

    @Test
    public void testRedactGcpCredentials() {
        String sql = "CREATE EXTERNAL CATALOG gcs_catalog\n" +
                "PROPERTIES (\n" +
                " \"type\" = \"hive\",\n" +
                " \"gcp.gcs.service_account_private_key\" = " +
                "   \"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqh\\n" +
                "     -----END PRIVATE KEY-----\",\n" +
                " \"gcp.gcs.service_account_private_key_id\" = \"key123456789\"\n" +
                ")";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("BEGIN PRIVATE KEY"), "Private key should be redacted");
        Assertions.assertFalse(redacted.contains("key123456789"), "Private key ID should be redacted");
        Assertions.assertTrue(redacted.contains("hive"), "Type should remain");
    }

    @Test
    public void testRedactHdfsCredentials() {
        String sql = "LOAD LABEL test_load\n" +
                "(\n" +
                "    DATA INFILE(\"hdfs://namenode:9000/path/to/file\")\n" +
                "    INTO TABLE test_table\n" +
                ")\n" +
                "WITH BROKER hdfs_broker\n" +
                "(\n" +
                "    \"hadoop.security.authentication\" = \"simple\",\n" +
                "    \"username\" = \"hdfs_user\",\n" +
                "    \"password\" = \"hdfs_password123\"\n" +
                ")";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("hdfs_password123"), "Hadoop password should be redacted");
        Assertions.assertFalse(redacted.contains("broker_password456"), "Broker password should be redacted");
        Assertions.assertTrue(redacted.contains("hdfs_user"), "Username can remain");
    }

    @Test
    public void testRedactFSCredentials() {
        String sql = "select * from FILES(\n" +
                "        \"path\" = \"s3://fs/people.parquet\",\n" +
                "        \"format\" = \"parquet\"\n" +
                "        \"fs.s3a.access.key\" = \"aaa\",\n" +
                "        \"fs.s3a.secret.key\" = \"bbb\",\n" +
                "        \"fs.ks3.AccessKey\" = \"ccc\",\n" +
                "        \"fs.ks3.AccessSecret\" = \"ddd\",\n" +
                "        \"fs.oss.accessKeyId\" = \"eee\",\n" +
                "        \"fs.oss.accessKeySecret\" = \"fff\",\n" +
                "        \"fs.cosn.userinfo.secretId\" = \"ggg\",\n" +
                "        \"fs.cosn.userinfo.secretKey\" = \"hhh\",\n" +
                "        \"fs.obs.access.key\" = \"iii\",\n" +
                "        \"fs.obs.secret.key\" = \"jjj\"\n" +
                ")";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("aaa"), "fs.s3a.access.key should be redacted");
        Assertions.assertFalse(redacted.contains("bbb"), "fs.s3a.secret.key should be redacted");
        Assertions.assertFalse(redacted.contains("ccc"), "fs.ks3.AccessKey should be redacted");
        Assertions.assertFalse(redacted.contains("ddd"), "fs.ks3.AccessSecret should be redacted");
        Assertions.assertFalse(redacted.contains("eee"), "fs.oss.accessKeyId should be redacted");
        Assertions.assertFalse(redacted.contains("fff"), "fs.oss.accessKeySecret should be redacted");
        Assertions.assertFalse(redacted.contains("ggg"), "fs.cosn.userinfo.secretId should be redacted");
        Assertions.assertFalse(redacted.contains("hhh"), "fs.cosn.userinfo.secretKey should be redacted");
        Assertions.assertFalse(redacted.contains("iii"), "fs.obs.access.key should be redacted");
        Assertions.assertFalse(redacted.contains("jjj"), "fs.obs.secret.key should be redacted");
        Assertions.assertTrue(redacted.contains("***"), "Should contain redacted marker");
    }

    @Test
    public void testRedactWithDifferentFormats() {
        // Test without spaces around equals
        String sql1 = "\"aws.s3.access_key\"=\"AKIAIOSFODNN7EXAMPLE\"";
        String redacted1 = SqlCredentialRedactor.redact(sql1);
        Assertions.assertFalse(redacted1.contains("AKIAIOSFODNN7EXAMPLE"));

        // Test without quotes on key(not supported)
        String sql2 = "aws.s3.secret_key = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"";
        String redacted2 = SqlCredentialRedactor.redact(sql2);
        Assertions.assertTrue(redacted2.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"));

        // Test with extra spaces
        String sql3 = "\"aws.s3.access_key\"   =   \"AKIAIOSFODNN7EXAMPLE\"";
        String redacted3 = SqlCredentialRedactor.redact(sql3);
        Assertions.assertFalse(redacted3.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    @Test
    public void testCaseInsensitive() {
        String sql = "\"AWS.S3.ACCESS_KEY\" = \"AKIAIOSFODNN7EXAMPLE\",\n" +
                "\"aws.s3.SECRET_key\" = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("AKIAIOSFODNN7EXAMPLE"), "Should redact case-insensitive");
        Assertions.assertFalse(redacted.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), "Should redact case-insensitive");
    }

    @Test
    public void testRedactPrefixedAwsSseCustomerKey() {
        String sql = "CREATE EXTERNAL CATALOG ice PROPERTIES (\n" +
                "    \"type\" = \"iceberg\",\n" +
                "    \"iceberg.catalog.aws.s3.sse.customer_key\" = \"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\"\n" +
                ")";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("MDEyMzQ1Njc4OWFiY2RlZj"), redacted);
        Assertions.assertTrue(redacted.contains("***"), redacted);
    }

    @Test
    public void testNullAndEmptySql() {
        Assertions.assertNull(SqlCredentialRedactor.redact(null));
        Assertions.assertEquals("", SqlCredentialRedactor.redact(""));
    }

    @Test
    public void testNoCredentials() {
        String sql = "SELECT * FROM table WHERE id = 1";
        Assertions.assertEquals(sql, SqlCredentialRedactor.redact(sql));
    }

    @Test
    public void testRedactFastPathReturnsSameInstanceForNonCredentialSql() {
        // When the SQL carries no credential marker, redact() must short-circuit and return the
        // input instance as-is, without running any regex pass or allocating a new string. The
        // regex passes always rebuild the string via StringBuilder.toString(), so reference
        // equality is a precise probe that the fast path was taken. This keeps the hot audit path
        // (run on every prepared-statement execution) cheap.
        String plainQuery = "SELECT a, b, c FROM t0 JOIN t1 ON t0.id = t1.id WHERE t0.v > 10 ORDER BY a";
        Assertions.assertSame(plainQuery, SqlCredentialRedactor.redact(plainQuery));

        String insertQuery = "INSERT INTO t0 VALUES (1, 'abc'), (2, 'def')";
        Assertions.assertSame(insertQuery, SqlCredentialRedactor.redact(insertQuery));

        // Sanity: SQL that actually carries a credential marker must NOT take the fast path and
        // still gets redacted into a different string.
        String credentialSql = "CREATE USER 'u1' IDENTIFIED BY 'secret'";
        String redacted = SqlCredentialRedactor.redact(credentialSql);
        Assertions.assertNotSame(credentialSql, redacted);
        Assertions.assertEquals("CREATE USER 'u1' IDENTIFIED BY '***'", redacted);
    }

    @Test
    public void testMultipleCredentials() {
        String sql = "CREATE STORAGE VOLUME test_volume\n" +
                "TYPE = S3\n" +
                "LOCATIONS = ('s3://bucket/path')\n" +
                "PROPERTIES (\n" +
                "    \"aws.s3.access_key\" = \"AKIAIOSFODNN7EXAMPLE\",\n" +
                "    \"aws.s3.secret_key\" = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\",\n" +
                "    \"aws.s3.region\" = \"us-west-2\",\n" +
                "    \"aws.s3.endpoint\" = \"s3.us-west-2.amazonaws.com\"\n" +
                ")";

        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertFalse(redacted.contains("AKIAIOSFODNN7EXAMPLE"), "Access key should be redacted");
        Assertions.assertFalse(redacted.contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), "Secret key should be redacted");
        Assertions.assertTrue(redacted.contains("us-west-2"), "Region should remain");
        Assertions.assertTrue(redacted.contains("s3.us-west-2.amazonaws.com"), "Endpoint should remain");

        // Count occurrences of ***
        int count = 0;
        int index = 0;
        while ((index = redacted.indexOf("***", index)) != -1) {
            count++;
            index += 3;
        }
        Assertions.assertEquals(2, count, "Should have exactly 2 redacted values");
    }

    @Test
    public void testRedactCreateAndAlterUserCredentialClauses() {
        String createPlainSql = "CREATE USER 'u1' IDENTIFIED BY 'secret'";
        Assertions.assertEquals("CREATE USER 'u1' IDENTIFIED BY '***'",
                SqlCredentialRedactor.redact(createPlainSql));

        String createHashedSql = "CREATE USER 'u1' IDENTIFIED BY PASSWORD '*59C70DA2'";
        Assertions.assertEquals("CREATE USER 'u1' IDENTIFIED BY PASSWORD '***'",
                SqlCredentialRedactor.redact(createHashedSql));

        String createNativePluginSql = "CREATE USER 'u1' IDENTIFIED WITH MYSQL_NATIVE_PASSWORD AS '*59C70DA2'";
        Assertions.assertEquals("CREATE USER 'u1' IDENTIFIED WITH MYSQL_NATIVE_PASSWORD AS '***'",
                SqlCredentialRedactor.redact(createNativePluginSql));

        String createLdapSql = "CREATE USER 'u1' IDENTIFIED WITH AUTHENTICATION_LDAP_SIMPLE "
                + "AS 'uid=test,dc=example,dc=io'";
        Assertions.assertEquals(createLdapSql, SqlCredentialRedactor.redact(createLdapSql));

        String alterPlainSql = "ALTER USER 'u1' IDENTIFIED BY 'secret'";
        Assertions.assertEquals("ALTER USER 'u1' IDENTIFIED BY '***'",
                SqlCredentialRedactor.redact(alterPlainSql));

        String alterHashedSql = "ALTER USER 'u1' IDENTIFIED BY PASSWORD '*59C70DA2'";
        Assertions.assertEquals("ALTER USER 'u1' IDENTIFIED BY PASSWORD '***'",
                SqlCredentialRedactor.redact(alterHashedSql));

        String alterNativePluginSql = "ALTER USER 'u1' IDENTIFIED WITH MYSQL_NATIVE_PASSWORD BY 'secret'";
        Assertions.assertEquals("ALTER USER 'u1' IDENTIFIED WITH MYSQL_NATIVE_PASSWORD BY '***'",
                SqlCredentialRedactor.redact(alterNativePluginSql));

        String alterLdapSql = "ALTER USER 'u1' IDENTIFIED WITH AUTHENTICATION_LDAP_SIMPLE "
                + "BY 'uid=test,dc=example,dc=io'";
        Assertions.assertEquals(alterLdapSql, SqlCredentialRedactor.redact(alterLdapSql));
    }

    @Test
    public void testRedactGroupProviderAndSecurityIntegrationCredentials() {
        // ALTER GROUP PROVIDER is the statement used to rotate an LDAP bind password, so the plain-text
        // password must not survive into the audit log.
        String alterSql = "ALTER GROUP PROVIDER ldap_gp SET (\"ldap_bind_root_pwd\" = \"rotated_secret\")";
        String alterRedacted = SqlCredentialRedactor.redact(alterSql);
        Assertions.assertFalse(alterRedacted.contains("rotated_secret"), "Bind password should be redacted");
        Assertions.assertTrue(alterRedacted.contains("***"), "Should contain redacted marker");

        String createSql = "CREATE GROUP PROVIDER ldap_gp PROPERTIES (\n" +
                "        \"type\" = \"ldap\",\n" +
                "        \"ldap_conn_url\" = \"ldaps://ldap.example.com:636\",\n" +
                "        \"ldap_bind_root_dn\" = \"cn=admin,dc=example,dc=com\",\n" +
                "        \"ldap_bind_root_pwd\" = \"bind_secret\",\n" +
                "        \"ldap_ssl_conn_trust_store_pwd\" = \"store_secret\",\n" +
                "        \"ldap_bind_base_dn\" = \"dc=example,dc=com\"\n" +
                ")";
        String createRedacted = SqlCredentialRedactor.redact(createSql);
        Assertions.assertFalse(createRedacted.contains("bind_secret"), "Bind password should be redacted");
        Assertions.assertFalse(createRedacted.contains("store_secret"), "Trust store password should be redacted");
        Assertions.assertTrue(createRedacted.contains("ldaps://ldap.example.com:636"),
                "Non-sensitive values should remain");
        Assertions.assertTrue(createRedacted.contains("cn=admin,dc=example,dc=com"),
                "Non-sensitive values should remain");

        // Security integrations carry their own key names - not the group provider's. Asserting on
        // ldap_bind_root_pwd here would pass even with security-integration coverage entirely absent,
        // because that key is the group provider's and is already covered above.
        String siSql = "CREATE SECURITY INTEGRATION ldap_si PROPERTIES("
                + "\"type\" = \"authentication_ldap_simple\","
                + "\"authentication_ldap_simple_bind_root_pwd\" = \"si_secret\","
                + "\"authentication_ldap_simple_ssl_conn_trust_store_pwd\" = \"si_store_secret\")";
        String siRedacted = SqlCredentialRedactor.redact(siSql);
        Assertions.assertFalse(siRedacted.contains("si_secret"),
                "Bind password should be redacted for security integrations too");
        Assertions.assertFalse(siRedacted.contains("si_store_secret"),
                "Trust store password should be redacted for security integrations too");

        String oauthSql = "CREATE SECURITY INTEGRATION oauth_si PROPERTIES("
                + "\"type\" = \"authentication_oauth2\", \"client_secret\" = \"oauth_secret\")";
        Assertions.assertFalse(SqlCredentialRedactor.redact(oauthSql).contains("oauth_secret"),
                "OAuth2 client_secret should be redacted");
    }

    @Test
    public void testRedactSetPasswordClause() {
        String plainSql = "SET PASSWORD = 'secret'";
        Assertions.assertEquals("SET PASSWORD = '***'", SqlCredentialRedactor.redact(plainSql));

        String plainForUserSql = "SET PASSWORD FOR 'test'@'%' = 'secret'";
        Assertions.assertEquals("SET PASSWORD FOR 'test'@'%' = '***'",
                SqlCredentialRedactor.redact(plainForUserSql));

        String sql = "SET PASSWORD FOR 'test'@'%' = PASSWORD('secret')";
        String redacted = SqlCredentialRedactor.redact(sql);
        Assertions.assertEquals("SET PASSWORD FOR 'test'@'%' = PASSWORD('***')", redacted);
    }

    /**
     * java.regex uses NFA algorithm, it cannot guarantee O(N) complexity, might run into timeout
     * when the string is very long.
     * RE2 is O(n)
     */
    @Test
    @Timeout(10)
    public void testLongString() {
        {
            // long key
            String longString = "1234567890".repeat(104857);
            String longSql = "INSERT INTO t1 VALUES(\"" + longString + "\", 1)";
            String redacted = SqlCredentialRedactor.redact(longSql);
            Assertions.assertEquals(longSql, redacted);
        }
        {
            // long key & value
            String longString = "a".repeat(104857);
            String longSql = "ALTER TABLE t1 SET PROPERTIES(\"" + longString + "\"= \"" + longString + "\")";
            String redacted = SqlCredentialRedactor.redact(longSql);
            Assertions.assertEquals(longSql, redacted);
            longSql = "ALTER TABLE t1 SET PROPERTIES('" + longString + "'= '" + longString + "')";
            redacted = SqlCredentialRedactor.redact(longSql);
            Assertions.assertEquals(longSql, redacted);
        }
        {
            // long value
            String longString = '"' + "a".repeat(104857) + '"';
            String longSql = "ALTER  TABLE t1 SET PROPERTIES('key'= " + longString + ")";
            String redacted = SqlCredentialRedactor.redact(longSql);
            Assertions.assertEquals(longSql, redacted);
        }
    }

    private static boolean showsSecret(String text) {
        return Stream.of(SECRET, OTHER_SECRET).anyMatch(secret -> IntStream.range(0, secret.length() - 3)
                .anyMatch(i -> text.contains(secret.substring(i, i + 4))));
    }

    private static List<Token> tokens(String sql) {
        return new StarRocksLexer(new CaseInsensitiveStream(CharStreams.fromString(sql))).getAllTokens().stream()
                .filter(token -> token.getChannel() == Token.DEFAULT_CHANNEL)
                .collect(Collectors.toList());
    }

    @Test
    public void testSecretIsMaskedWithAnyFillerBetweenAnyTwoTokens() {
        SessionVariable sessionVariable = new SessionVariable();
        List<String> failures = new ArrayList<>();
        int cases = 0;
        for (String sql : STATEMENTS_WITH_SECRET) {
            List<Token> tokens = tokens(sql);
            for (int i = 1; i < tokens.size(); i++) {
                for (String filler : FILLERS) {
                    String filled = sql.substring(0, tokens.get(i - 1).getStopIndex() + 1) + filler
                            + sql.substring(tokens.get(i).getStartIndex());
                    Assertions.assertDoesNotThrow(() -> SqlParser.parse(filled, sessionVariable), filled);
                    String redacted = SqlCredentialRedactor.redact(filled);
                    if (showsSecret(redacted)) {
                        failures.add("secret visible: " + redacted);
                    } else if (!redacted.equals(SqlCredentialRedactor.redact(redacted))) {
                        failures.add("not stable: " + redacted);
                    }
                    cases++;
                }
            }
        }
        Assertions.assertTrue(failures.isEmpty(), failures.size() + " of " + cases + " cases failed: "
                + failures.stream().limit(20).collect(Collectors.joining(" || ")));
        Assertions.assertEquals(1338, cases);
    }

    // Masking the result again changes nothing.
    private static void assertRedacted(String expected, String sql) {
        Assertions.assertEquals(expected, SqlCredentialRedactor.redact(sql));
        Assertions.assertEquals(expected, SqlCredentialRedactor.redact(expected));
    }

    @Test
    public void testDoubledQuotesInValue() {
        assertRedacted("ALTER CATALOG c SET (\"password\" = ***)",
                "ALTER CATALOG c SET (\"password\" = \"ab\"\"rest\")");
        assertRedacted("CREATE USER u IDENTIFIED BY '***'", "CREATE USER u IDENTIFIED BY 'ab''rest'");
        assertRedacted("SET PASSWORD = \"***\"", "SET PASSWORD = \"ab\"\"rest\"");
        // Inside a string literal
        assertRedacted("PREPARE s FROM 'SELECT * FROM FILES(\"password\" = ***)'",
                "PREPARE s FROM 'SELECT * FROM FILES(\"password\" = \"ab\"\"rest\")'");
        assertRedacted("PREPARE s FROM \"SELECT * FROM FILES('password' = ***)\"",
                "PREPARE s FROM \"SELECT * FROM FILES('password' = 'ab''rest')\"");
    }

    // A quoted value is taken as a whole.
    @Test
    public void testCommaInValueInsideStringLiteral() {
        assertRedacted("PREPARE s FROM 'SELECT * FROM FILES(\"password\" = ***)'",
                "PREPARE s FROM 'SELECT * FROM FILES(\"password\" = \"ab,rest\")'");
        assertRedacted("PREPARE s FROM \"SELECT * FROM FILES('password' = ***)\"",
                "PREPARE s FROM \"SELECT * FROM FILES('password' = 'ab,rest')\"");
    }

    // The lexer reports errors to stderr with the text that it could not read.
    @Test
    public void testLexerPrintsNothing() {
        PrintStream err = System.err;
        ByteArrayOutputStream printed = new ByteArrayOutputStream();
        System.setErr(new PrintStream(printed, true));
        try {
            SqlCredentialRedactor.redact("SET PASSWORD = '" + SECRET);
            SqlCredentialRedactor.redactKeepingSyntax("SELECT f('password' = '" + SECRET + "', 'open");
        } finally {
            System.setErr(err);
        }
        assertEquals("", printed.toString());
    }

    @Test
    public void testNameWithBackslashOrSpaces() {
        // The parser drops the backslash and trims the name.
        assertRedacted("ALTER CATALOG c SET (\"aws.s3.sse.\\customer_key\" = ***)",
                "ALTER CATALOG c SET (\"aws.s3.sse.\\customer_key\" = \"" + SECRET + "\")");
        assertRedacted("ALTER CATALOG c SET (\"p\\assword\" = ***)",
                "ALTER CATALOG c SET (\"p\\assword\"=\"" + SECRET + "\")");
        assertRedacted("ALTER CATALOG c SET (\"AWS.S3.SSE.\\CUSTOMER_KEY\" = ***)",
                "ALTER CATALOG c SET (\"AWS.S3.SSE.\\CUSTOMER_KEY\" = \"" + SECRET + "\")");
        assertRedacted("ALTER CATALOG c SET (\" AWS.S3.SECRET_KEY \" = ***)",
                "ALTER CATALOG c SET (\" AWS.S3.SECRET_KEY \" = \"" + SECRET + "\")");
    }

    @Test
    public void testEmojiBeforeSecret() {
        assertRedacted("SELECT '😀😀' FROM FILES(\"aws.s3.secret_key\" = ***, \"x\" = '😀', \"password\" = ***)",
                "SELECT '😀😀' FROM FILES(\"aws.s3.secret_key\" = \"" + SECRET + "\", \"x\" = '😀', "
                        + "\"password\" = '" + OTHER_SECRET + "')");
        assertRedacted("SET @a = '😀', PASSWORD = '***'", "SET @a = '😀', PASSWORD = '😀" + SECRET + "'");
        assertRedacted("CREATE USER '😀' IDENTIFIED BY /*😀*/ '***'",
                "CREATE USER '😀' IDENTIFIED BY /*😀*/ '😀" + SECRET + "'");
    }

    @Test
    public void testPasswordAsLaterItemOfSet() {
        assertRedacted("SET query_timeout = 5, PASSWORD = PASSWORD('***')",
                "SET query_timeout = 5, PASSWORD = PASSWORD('" + SECRET + "')");
        assertRedacted("SET query_timeout = 5, PASSWORD FOR 'u'@'%' = '***'",
                "SET query_timeout = 5, PASSWORD FOR 'u'@'%' = '" + SECRET + "'");
        // Only the password item
        assertRedacted("SET PASSWORD = '***', @a = 'plain'", "SET PASSWORD = '" + SECRET + "', @a = 'plain'");
        // Not the password of a SET statement
        assertRedacted("SET PASSWORD = '***'; SELECT a = 'plain' FROM t",
                "SET PASSWORD = '" + SECRET + "'; SELECT a = 'plain' FROM t");
        assertRedacted("SET @a = password = 'plain'", "SET @a = password = 'plain'");
        assertRedacted("SET @a = 1; SELECT a, password = 'plain' FROM t",
                "SET @a = 1; SELECT a, password = 'plain' FROM t");
    }

    @Test
    public void testLdapPluginUnchanged() {
        String unquoted = "CREATE USER u IDENTIFIED WITH AUTHENTICATION_LDAP_SIMPLE AS /* c */ 'uid=test,dc=io'";
        assertRedacted(unquoted, unquoted);
    }

    @Test
    public void testUserNameInQuotesUnchanged() {
        assertRedacted("SET PASSWORD FOR 'test'@'%' /* = */ = '***'",
                "SET PASSWORD FOR 'test'@'%' /* = */ = '" + SECRET + "'");
        assertRedacted("SET PASSWORD FOR \"test\"@\"%\" = PASSWORD(\"***\")",
                "SET PASSWORD FOR \"test\"@\"%\" = PASSWORD(\"" + SECRET + "\")");
    }

    @Test
    public void testMissingQuoteInAnotherProperty() {
        assertRedacted("ALTER CATALOG c SET (\"a\" = \"b, \"aws.s3.sse.customer_key\" = ***)",
                "ALTER CATALOG c SET (\"a\" = \"b, \"aws.s3.sse.customer_key\" = \"" + SECRET + "\")");
    }

    @Test
    public void testCommentInSqlInsideStringLiteral() {
        assertRedacted("PREPARE s FROM 'SELECT * FROM FILES(\"aws.s3.secret_key\" = ***)'",
                "PREPARE s FROM 'SELECT * FROM FILES(\"aws.s3.secret_key\" /* c */ = \"" + SECRET + "\")'");
        assertRedacted("PREPARE s FROM 'SELECT * FROM FILES(\"password\" = ***)'",
                "PREPARE s FROM 'SELECT * FROM FILES(\"password\"　=　-- c\n\"" + SECRET + "\")'");
        assertRedacted("PREPARE s FROM 'SELECT * FROM FILES(\" pwd \" = ***)'",
                "PREPARE s FROM 'SELECT * FROM FILES(\" pwd \" = \"" + SECRET + "\")'");
        // Escaped quotes of the outer literal, also of two literals around each other
        assertRedacted("PREPARE s FROM \"SELECT * FROM FILES(\\\"aws.s3.sse.customer_key\\\" = ***)\"",
                "PREPARE s FROM \"SELECT * FROM FILES(\\\"aws.s3.sse.customer_key\\\" = \\\"" + SECRET + "\\\")\"");
        assertRedacted("PREPARE s FROM 'SELECT * FROM FILES(\\'aws.s3.sse.customer_key\\' = ***)'",
                "PREPARE s FROM 'SELECT * FROM FILES(\\'aws.s3.sse.customer_key\\' = \\'" + SECRET + "\\')'");
        assertRedacted("SELECT '(\\\\\\\"password\\\\\\\" = ***)'",
                "SELECT '(\\\\\\\"password\\\\\\\" = \\\\\\\"" + SECRET + "\\\\\\\")'");
    }

    @Test
    public void testValueCutInTheMiddle() {
        assertRedacted("ALTER CATALOG c SET (\"aws.s3.secret_key\" = ***",
                "ALTER CATALOG c SET (\"aws.s3.secret_key\" = \"" + SECRET);
        assertRedacted("ALTER CATALOG c SET (\"aws.s3.secret_key\" = ***",
                "ALTER CATALOG c SET (\"aws.s3.secret_key\" /* c */ = \"" + SECRET);
    }

    @Test
    public void testCommentLikeTextInStringsUnchanged() {
        assertRedacted("SELECT * FROM FILES(\"path\" = \"s3://a/--b/*c*/\", \"aws.s3.secret_key\" = ***)",
                "SELECT * FROM FILES(\"path\" = \"s3://a/--b/*c*/\", \"aws.s3.secret_key\" = \"" + SECRET + "\")");
    }

    @Test
    public void testSeveralStatements() {
        assertRedacted("SELECT 1; SET PASSWORD = '***'; CREATE USER u IDENTIFIED BY /* c */ '***'; "
                        + "SET @x = 1, PASSWORD = /* c */ '***'",
                "SELECT 1; SET PASSWORD = '" + SECRET + "'; CREATE USER u IDENTIFIED BY /* c */ '" + OTHER_SECRET
                        + "'; SET @x = 1, PASSWORD = /* c */ '" + SECRET + "'");
    }

    // The parser stops at an unclosed comment. Reading the tokens behind it would take quadratic time.
    @Test
    @Timeout(10)
    public void testUnclosedComments() {
        // "/" and "*" apart are no comment.
        assertRedacted("SELECT 1 / * 2; SET PASSWORD = /* c */ '***'",
                "SELECT 1 / * 2; SET PASSWORD = /* c */ '" + SECRET + "'");
        String sql = "SELECT 'password' " + "/* x ".repeat(100_000);
        assertRedacted(sql, sql);
        assertRedacted("SET PASSWORD = /* c */ '***' /* open", "SET PASSWORD = /* c */ '" + SECRET + "' /* open");
        // The same for the parse that tells a property from a comparison
        String comments = "/* x ".repeat(100_000);
        assertEquals("SELECT ('password' = '***') " + comments,
                SqlCredentialRedactor.redactKeepingSyntax("SELECT ('password' = '" + SECRET + "') " + comments));
    }

    @Test
    public void testOrdinaryStatementsUnchanged() {
        for (String sql : List.of(
                "SELECT * FROM t WHERE password = 'x'",
                "SELECT a, password = 'x' FROM t",
                "SELECT 'password', 'x' FROM t",
                "SELECT * FROM t WHERE name = 'password' AND v = 'x'",
                "SELECT * FROM t WHERE \"password\" IN ('x', 'y')",
                "INSERT INTO t VALUES ('password', 'identified', 'x')",
                "SHOW VARIABLES LIKE 'password'",
                "SET @password = 'x'",
                "SELECT password 'x' FROM t",
                "SET password_history = 'x'",
                "SELECT identified, 'x' FROM t GROUP BY identified",
                "GRANT SELECT ON TABLE password TO USER 'x'@'%'",
                "SELECT * FROM t -- password = 'x'",
                "CREATE TABLE password (pwd VARCHAR(10) DEFAULT 'x')",
                "SELECT 'identified by', \"x\" FROM t")) {
            assertRedacted(sql, sql);
        }
        // Statements that the patterns already masked keep the same result.
        assertRedacted("SELECT * FROM t WHERE 'password' = *** AND id = 1",
                "SELECT * FROM t WHERE 'password' = \"x\" AND id = 1");
        assertRedacted("SELECT * FROM t WHERE \"pwd\" = *** -- note", "SELECT * FROM t WHERE \"pwd\" = \"x\" -- note");
        assertRedacted("UPDATE t SET password = '***' WHERE id = 1", "UPDATE t SET password = 'x' WHERE id = 1");
    }

    @Test
    public void testEscapesAtTheEndsOfAName() {
        for (String name : new String[] {"\\taws.s3.sse.customer_key", "aws.s3.sse.customer_key\\n",
                "\\0aws.s3.sse.customer_key\\Z"}) {
            assertRedacted("SELECT * FROM FILES ('" + name + "' = ***)",
                    "SELECT * FROM FILES ('" + name + "' = '" + SECRET + "')");
        }
    }

    private static void assertStillParses(String expected, String sql) {
        String redacted = SqlCredentialRedactor.redactKeepingSyntax(sql);
        Assertions.assertDoesNotThrow(() -> SqlParser.parse(redacted, new SessionVariable()), redacted);
        Assertions.assertFalse(showsSecret(redacted), redacted);
        assertEquals(expected, redacted);
    }

    @Test
    public void testRedactKeepingSyntaxWithoutSecret() {
        for (String sql : List.of(
                "SELECT * FROM t WHERE 'password' = event_type AND tenant_id = 42",
                "SELECT * FROM t WHERE \"pwd\" <> event_type",
                "SELECT * FROM t WHERE 'password' IN (event_type, 'x') AND \"pwd\" NOT IN ('y')",
                "SELECT * FROM t WHERE 'password' LIKE event_type OR event_type LIKE '%pwd%'",
                "SELECT * FROM t WHERE \"password\" = 1 AND 'pwd' = -1",
                "SELECT * FROM t WHERE password = 'x' -- password = 'y'\n",
                "SELECT /*+ SET_VAR(query_timeout = 1) */ 'identified', 'x' FROM t /* password */")) {
            assertStillParses(sql, sql);
        }
    }

    // A predicate must keep its result, so a comparison there is not a property.
    @Test
    public void testRedactKeepingSyntaxKeepsAComparisonOfLiterals() {
        for (String sql : List.of(
                "SELECT * FROM t WHERE 'password' = 'password' AND tenant_id = 42",
                "SELECT * FROM t WHERE tenant_id = 42 AND 'password' = 'x'",
                "SELECT * FROM t WHERE tenant_id = 42 OR 'pwd' = 'x'",
                "SELECT * FROM t WHERE NOT 'password' = 'x'",
                "SELECT * FROM t a JOIN t b ON 'password' = 'x'",
                "SELECT CASE WHEN 'password' = 'x' THEN 1 END FROM t")) {
            for (String quoted : List.of(sql, sql.replace('\'', '"'))) {
                assertStillParses(quoted, quoted);
            }
        }
        assertStillParses("SELECT * FROM FILES(/* a */ 'password' = '***', -- b\n 'pwd' = '***')",
                "SELECT * FROM FILES(/* a */ 'password' = '" + SECRET + "', -- b\n 'pwd' = '" + OTHER_SECRET + "')");
    }

    // The grammar tells a property from a comparison, also behind "(" or ",".
    @Test
    public void testRedactKeepingSyntaxKeepsAComparisonBehindAParenthesisOrComma() {
        for (String sql : List.of(
                "SELECT IF('password' = 'password', 1, 0)",
                "SELECT * FROM t WHERE ('password' = 'x')",
                "SELECT * FROM t WHERE ('password' = 'x' OR k = 1) AND v IN (1, 'pwd' = 'x')",
                "SELECT f(a, 'pwd' = 'x') FROM t",
                "SELECT * FROM t WHERE v IN ('password' = 'x', 'pwd' = 'y')",
                "SELECT CASE ('password' = 'x') WHEN true THEN 1 ELSE IF('pwd' = 'x', 3, 4) END FROM t",
                "SELECT ['password' = 'x', 'pwd' = 'y'] FROM t",
                "SELECT map{'password' = 'x': 1, 2: 'pwd' = 'y'} FROM t",
                "CREATE VIEW v AS SELECT IF('password' = 'x', 1, 0)",
                "SELECT IF('password' = 'password', 1, 0) FROM generate_series(1, 2)",
                "SELECT * FROM f(k OR 'pwd' = 'x')",
                // Nested in an argument of a table function, or outside it
                "SELECT IF('password' = 'password', 1, 0) "
                        + "FROM TABLE(generate_series(IF('password' = 'password', 1, 2), 3))",
                "SELECT IF('password' = 'password', 1, 0) "
                        + "FROM TABLE(generate_series(IF(NOT 'password' = 'password', 2, 1), 3))",
                "SELECT * FROM generate_series(IF('password' = 'password', 2, 1), 3) WHERE ('pwd' = 'x')",
                "SELECT * FROM TABLE(generate_series(start => IF('password' = 'password', 2, 1), end => 3))",
                // A direct argument of a built-in table function
                "SELECT * FROM TABLE(generate_series(start => 'password' = 'password', end => 3))",
                "SELECT * FROM TABLE(generate_series(1, 'password' = 'password'))",
                "SELECT * FROM `Generate_Series`('password' = 'password', 3)",
                "SELECT ('password' = 'x')" + " OR a = 1".repeat(20_000))) {
            for (String quoted : List.of(sql, sql.replace('\'', '"'))) {
                assertStillParses(quoted, quoted);
            }
        }
    }

    @Test
    public void testRedactKeepingSyntaxMasksEveryPropertyList() {
        for (String sql : List.of(
                "SELECT * FROM FILES('password' = '%s')",
                "CREATE EXTERNAL CATALOG c PROPERTIES ('password' = '%s')",
                "ALTER CATALOG c SET ('password' = '%s')",
                "LOAD LABEL db.l (DATA INFILE('f') INTO TABLE t) WITH BROKER ('password' = '%s')",
                "LOAD LABEL db.l (DATA INFILE('f') INTO TABLE t) WITH BROKER b ('password' = '%s')",
                "LOAD LABEL db.l (DATA INFILE('f') INTO TABLE t) WITH RESOURCE r ('password' = '%s')",
                "CREATE ROUTINE LOAD db.job ON t FROM KAFKA ('password' = '%s')")) {
            assertStillParses(sql.replace("%s", "***"), sql.replace("%s", SECRET));
        }
        // A property without parentheses. The grammar takes it here, though the AST builder rejects the name.
        assertEquals("SET PROPERTY 'password' = '***'",
                SqlCredentialRedactor.redactKeepingSyntax("SET PROPERTY 'password' = '" + SECRET + "'"));
        // Only the secret is masked, also behind characters that take two chars.
        String sql = "SELECT '😀😀', IF('password' = 'password', '😀', 0) "
                + "FROM FILES('x' = '😀', 'password' = '%s') WHERE ('pwd' = 'x')";
        assertStillParses(sql.replace("%s", "***"), sql.replace("%s", SECRET));
    }

    // A mistyped FILES parses as a table function, whose arguments are comparisons to the grammar.
    @Test
    public void testRedactKeepingSyntaxMasksPropertiesOfAMistypedFiles() {
        for (String sql : List.of(
                "SELECT * FROM FILE('aws.s3.secret_key' = '%s', 'format' = 'parquet')",
                "SELECT * FROM FILE('format' = 'parquet', 'aws.s3.secret_key' = '%s')",
                "SELECT * FROM TABLE(FILE('format' = 'parquet', 'aws.s3.secret_key' = '%s'))",
                "SELECT * FROM TBLE(FILE('format' = 'parquet', 'aws.s3.secret_key' = '%s'))",
                // Without its spaces, "- -" would start a comment
                "SELECT * FROM FILE(1 - -1, 'p\\assword' = '%s')")) {
            for (String quoted : List.of(sql, sql.replace('\'', '"'))) {
                assertStillParses(quoted.replace("%s", "***"), quoted.replace("%s", SECRET));
                Assertions.assertTrue(SqlCredentialRedactor.carriesSecret(quoted.replace("%s", SECRET)), quoted);
            }
        }
    }

    @Test
    public void testRedactKeepingSyntaxKnowsEveryBuiltinTableFunction() {
        FunctionSet functionSet = new FunctionSet();
        TableFunction.initBuiltins(functionSet);
        List<String> names = functionSet.getBuiltinFunctions().stream().map(Function::functionName).toList();
        Assertions.assertTrue(names.contains("generate_series") && names.contains("unnest"), names.toString());
        for (String name : names) {
            for (String written : List.of(name, name.toUpperCase(Locale.ROOT))) {
                String sql = "SELECT * FROM " + written + "(1, 'password' = 'password')";
                assertEquals(sql, SqlCredentialRedactor.redactKeepingSyntax(sql));
            }
        }
    }

    // The name of a named argument follows neither "(" nor ",", so in a mistyped call its value stays in the saved SQL.
    @Test
    public void testNamedArgumentOfAnUnknownCallIsNotMasked() {
        String sql = "SELECT * FROM TABLE(FILE(a => 'aws.s3.secret_key' = '" + SECRET + "'))";
        assertEquals(sql, SqlCredentialRedactor.redactKeepingSyntax(sql));
        Assertions.assertTrue(SqlCredentialRedactor.carriesSecret(sql));
    }

    // Only the call of the unknown function changes.
    @Test
    public void testRedactKeepingSyntaxOutsideAnUnknownCall() {
        String sql = "SELECT IF('password' = 'password', 1, 0) FROM TBLE(FILE('password' = '%s')) "
                + "WHERE ('pwd' = 'x')";
        assertStillParses(sql.replace("%s", "***"), sql.replace("%s", SECRET));
    }

    // A value without quotes stays in the saved SQL, but no message about the statement is kept.
    @Test
    public void testMistypedFilesWithAnUnquotedValueCarriesASecret() {
        IllegalStateException error = new IllegalStateException("bad " + SECRET);
        for (String sql : List.of(
                "SELECT * FROM FILE('aws.s3.secret_key' = %s)",
                "SELECT * FROM FILE(\"aws.s3.secret_key\" /* c */ = -- d\n %s)",
                "SELECT * FROM TABLE(FILE('format' = 'parquet', 'password' = %s))")) {
            Assertions.assertTrue(SqlCredentialRedactor.carriesSecret(sql.replace("%s", SECRET)), sql);
            assertEquals(IllegalStateException.class.getName(),
                    SqlCredentialRedactor.redactException(sql.replace("%s", SECRET), error).getMessage());
        }
    }

    @Test
    public void testRedactKeepingSyntaxOfTextThatDoesNotParse() {
        for (String sql : List.of(
                "SELECT * FROM FILES('password' = '%s') WHERE",
                "SELECT f(a, 'pwd' = '%s'",
                // Over a limit of the parser
                "SELECT f(a, 'pwd' = '%s') FROM t WHERE k IN (" + "1, ".repeat(10_000) + "1)",
                // Too deep for the parser
                "SELECT f(a, 'pwd' = '%s') FROM " + "(SELECT * FROM ".repeat(10_000) + "t" + ")".repeat(10_000))) {
            assertEquals(sql.replace("%s", "***"),
                    SqlCredentialRedactor.redactKeepingSyntax(sql.replace("%s", SECRET)));
        }
        String comparison = "SELECT * FROM t WHERE 'password' = 'x' AND";
        assertEquals(comparison, SqlCredentialRedactor.redactKeepingSyntax(comparison));
    }

    @Test
    public void testRedactKeepingSyntaxParsesUnderTheLimitsOfTheSession() {
        // More values than the parser takes by default
        String sql = "SELECT IF('password' = 'password', 1, 0) WHERE 1 IN (" + "1, ".repeat(10_000) + "1)";
        ConnectContext context = new ConnectContext();
        context.getSessionVariable().setExprChildrenLimit(10_002);
        try (var scope = context.bindScope()) {
            assertEquals(sql, SqlCredentialRedactor.redactKeepingSyntax(sql));
            Assertions.assertFalse(SqlCredentialRedactor.carriesSecret(sql));
        }
    }

    @Test
    public void testCarriesSecret() {
        for (String sql : List.of(
                "SELECT * FROM t",
                "SELECT * FROM t WHERE 'password' = event_type AND tenant_id = 42",
                "SELECT IF('password' = 'password', 1, 0)",
                "SELECT * FROM t WHERE ('pwd' = 'x')")) {
            Assertions.assertFalse(SqlCredentialRedactor.carriesSecret(sql), sql);
        }
        Assertions.assertFalse(SqlCredentialRedactor.carriesSecret(null));
        for (String sql : STATEMENTS_WITH_SECRET) {
            Assertions.assertTrue(SqlCredentialRedactor.carriesSecret(sql), sql);
        }
        // Text that does not parse, and SQL or a comment that holds a secret
        for (String sql : List.of(
                "SELECT * FROM t WHERE 'password' = event_type AND",
                "CREATE EXTERNAL CATALOG c PROPERTIES ('aws.s3.secret_key' = " + SECRET + ")",
                "CREATE EXTERNAL CATALOG c PROPERTIES ('aws.s3.secret_key' = '" + SECRET,
                "SELECT 'SET PASSWORD = \"" + SECRET + "\"'",
                "SELECT 1 -- 'password' = '" + SECRET + "'")) {
            Assertions.assertTrue(SqlCredentialRedactor.carriesSecret(sql), sql);
        }
    }

    @Test
    public void testRedactKeepingSyntaxKeepsTheQuotesOfAValue() {
        // Only the value changes, and it stays in its own quotes.
        for (String sql : List.of(
                "SELECT * FROM FILES(\"path\" = \"s3://a\", \"aws.s3.secret_key\" = \"%s\")",
                "SELECT * FROM FILES('path' = 's3://a', 'aws.s3.secret_key' = '%s')",
                "SELECT * FROM FILES('aws.s3.secret_key' = \"%s\", \"aws.s3.access_key\"='%s')",
                "SELECT * FROM FILES(\"aws.s3.secret_key\" /* a, 'b' */ = -- c\n '%s' /*+ h */, \"a\" = \"b\")",
                "SELECT * FROM FILES(\"password\"\n\t= \u3000 \"%s\")",
                "SELECT * FROM FILES(\"password\" = \"%s\") a JOIN FILES(\"pwd\" = '%s') b ON a.k = b.k",
                "SELECT '😀😀' FROM FILES(\"aws.s3.secret_key\" = /*😀*/ \"%s\", \"x\" = '😀', \"password\" = '%s')",
                "ALTER CATALOG c SET (\"p\\assword\" = \"%s\")",
                "SELECT * FROM FILES(\" AWS.S3.SECRET_KEY \" = '%s') WHERE 'password' = event_type")) {
            assertStillParses(sql.replace("%s", "***"), sql.replaceFirst("%s", SECRET).replace("%s", OTHER_SECRET));
        }
        for (String value : List.of("\"ab\"\"%s\"", "\"ab\\\"%s\"", "\"%s\\\\\"", "\"a,b)%s\"")) {
            assertStillParses("SELECT * FROM FILES(\"password\" = \"***\")",
                    "SELECT * FROM FILES(\"password\" = " + String.format(value, SECRET) + ")");
        }
        for (String value : List.of("'ab''%s'", "'ab\\'%s'", "'ab\"%s'")) {
            assertStillParses("SELECT * FROM FILES(\"password\" = '***')",
                    "SELECT * FROM FILES(\"password\" = " + String.format(value, SECRET) + ")");
        }
    }

    @Test
    public void testRedactKeepingSyntaxOfSqlInsideStringLiteral() {
        for (String literal : List.of(
                "'SELECT * FROM FILES(\"aws.s3.secret_key\" = \"%s\")'",
                "'SELECT * FROM FILES(\\'aws.s3.secret_key\\' = \\'%s\\')'",
                "'SELECT * FROM FILES(\"password\" = ''%s'')'",
                "'SET PASSWORD = \"%s\"'",
                "'CREATE USER u IDENTIFIED BY ''%s'''")) {
            assertStillParses("SELECT '***' AS q, 'x' FROM t WHERE 'password' = event_type",
                    "SELECT " + String.format(literal, SECRET) + " AS q, 'x' FROM t WHERE 'password' = event_type");
        }
        for (String literal : List.of(
                "\"SELECT * FROM FILES('aws.s3.secret_key' = '%s')\"",
                "\"SELECT * FROM FILES(\\\"aws.s3.secret_key\\\" = \\\"%s\\\")\"",
                "\"SELECT * FROM FILES('password' = \"\"%s\"\")\"")) {
            assertStillParses("SELECT \"***\" FROM t", "SELECT " + String.format(literal, SECRET) + " FROM t");
        }
    }

    @Test
    public void testRedactKeepingSyntaxOfComments() {
        for (String comment : List.of(
                "-- \"password\" = \"%s\"\n",
                "/* \"aws.s3.secret_key\" = \"%s\" */",
                "/* 'password' = %s */",
                "/*+ SET_USER_VARIABLE(@a = (SELECT k FROM FILES(\"password\" = \"%s\"))) */")) {
            assertStillParses("SELECT /* *** */ 1 FROM t", "SELECT " + String.format(comment, SECRET) + " 1 FROM t");
        }
    }

    @Test
    public void testRedactKeepingSyntaxOfEveryStatementForm() {
        for (String sql : STATEMENTS_WITH_SECRET) {
            String redacted = SqlCredentialRedactor.redactKeepingSyntax(sql);
            Assertions.assertDoesNotThrow(() -> SqlParser.parse(redacted, new SessionVariable()), redacted);
            Assertions.assertFalse(showsSecret(redacted), redacted);
        }
    }

    @Test
    public void testRedactKeepingSyntaxFastPath() {
        assertNull(SqlCredentialRedactor.redactKeepingSyntax(null));
        for (String sql : List.of("", "SELECT * FROM t WHERE a = 'x'")) {
            assertSame(sql, SqlCredentialRedactor.redactKeepingSyntax(sql));
        }
    }

    @Test
    public void testExceptionOfStatementWithoutSecretIsUnchanged() {
        IllegalStateException error = new IllegalStateException("failed");
        assertSame(error, SqlCredentialRedactor.redactException(
                "SELECT * FROM t WHERE 'password' = event_type AND tenant_id = 42", error));
    }

    @Test
    public void testExceptionOfMaskedStatementHasNoMessage() {
        IllegalStateException error = new IllegalStateException("error " + SECRET,
                new IllegalArgumentException("cause " + SECRET));
        assertSame(error, SqlCredentialRedactor.redactException("SELECT 1", error));
        assertSame(error, SqlCredentialRedactor.redactException(null, error));

        Throwable masked = SqlCredentialRedactor.redactException("SET PASSWORD = '" + SECRET + "'", error);
        assertEquals(IllegalStateException.class.getName(), masked.getMessage());
        assertArrayEquals(error.getStackTrace(), masked.getStackTrace());
        assertEquals(IllegalArgumentException.class.getName(), masked.getCause().getMessage());
        assertArrayEquals(error.getCause().getStackTrace(), masked.getCause().getStackTrace());
        assertNull(masked.getCause().getCause());
    }

    private static List<String> maskedMessages(Throwable error) {
        List<String> messages = new ArrayList<>();
        for (Throwable copy = SqlCredentialRedactor.redactException("SET PASSWORD = '" + SECRET + "'", error);
                copy != null; copy = copy.getCause()) {
            messages.add(copy.getMessage());
        }
        return messages;
    }

    @Test
    public void testExceptionCopyKeepsAtMostSixteenCauses() {
        IllegalStateException circle = new IllegalStateException(SECRET);
        circle.initCause(new IllegalArgumentException(SECRET, circle));
        Throwable sixteenCauses = new RuntimeException(SECRET);
        for (int i = 0; i < 16; i++) {
            sixteenCauses = new RuntimeException(SECRET, sixteenCauses);
        }
        assertEquals(Collections.nCopies(17, RuntimeException.class.getName()), maskedMessages(sixteenCauses));

        Throwable longChain = sixteenCauses;
        for (int i = 0; i < 100_000; i++) {
            longChain = new RuntimeException(SECRET, longChain);
        }
        for (Throwable error : new Throwable[] {circle, longChain}) {
            List<String> messages = maskedMessages(error);
            assertEquals(18, messages.size(), messages.toString());
            assertEquals("further causes omitted", messages.get(17));
            Assertions.assertFalse(messages.stream().anyMatch(SqlCredentialRedactorTest::showsSecret), messages.toString());
        }
    }
}
