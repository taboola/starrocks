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

import com.google.common.collect.ImmutableSet;
import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import com.starrocks.authentication.LDAPGroupProvider;
import com.starrocks.connector.share.credential.CloudConfigurationConstants;
import com.starrocks.fs.hdfs.HdfsFsManager;
import com.starrocks.sql.ast.CreateRoutineLoadStmt;
import com.starrocks.sql.ast.LoadStmt;
import com.starrocks.sql.parser.AstBuilder;
import com.starrocks.sql.parser.CaseInsensitiveStream;
import com.starrocks.sql.parser.StarRocksLexer;
import org.antlr.v4.runtime.CharStreams;
import org.antlr.v4.runtime.CommonToken;
import org.antlr.v4.runtime.Token;

import java.util.HashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Utility class to redact sensitive credentials from SQL strings.
 * This is primarily used when SQL parsing fails and we need to log the original SQL statement
 * without exposing credentials in audit logs.
 */
public class SqlCredentialRedactor {

    // Set of credential keys that should be redacted.
    //
    // Seeded from PrintableMap.SENSITIVE_KEY rather than hand-copied from it: the two registries
    // exist for the same purpose - PrintableMap masks what SHOW CREATE prints, this masks what the
    // audit log records - and keeping two hand-maintained copies is what let
    // authentication_ldap_simple_bind_root_pwd, authentication_ldap_simple_ssl_conn_trust_store_pwd
    // and client_secret be masked in one and printed in plain text in the other. Adding a key to
    // PrintableMap now covers both.
    private static final Set<String> CREDENTIAL_KEYS = ImmutableSet.<String>builder()
            .addAll(PrintableMap.SENSITIVE_KEY)
            .add(CloudConfigurationConstants.AWS_S3_ACCESS_KEY)
            .add(CloudConfigurationConstants.AWS_S3_SECRET_KEY)
            .add(CloudConfigurationConstants.AWS_S3_SESSION_TOKEN)
            .add(CloudConfigurationConstants.AWS_GLUE_ACCESS_KEY)
            .add(CloudConfigurationConstants.AWS_GLUE_SECRET_KEY)
            .add(CloudConfigurationConstants.AWS_GLUE_SESSION_TOKEN)
            .add(CloudConfigurationConstants.AZURE_BLOB_SHARED_KEY)
            .add(CloudConfigurationConstants.AZURE_BLOB_SAS_TOKEN)
            .add(CloudConfigurationConstants.AZURE_BLOB_OAUTH2_CLIENT_ID)
            .add(CloudConfigurationConstants.AZURE_BLOB_OAUTH2_CLIENT_SECRET)
            .add(CloudConfigurationConstants.AZURE_ADLS1_OAUTH2_CLIENT_ID)
            .add(CloudConfigurationConstants.AZURE_ADLS1_OAUTH2_CREDENTIAL)
            .add(CloudConfigurationConstants.AZURE_ADLS2_SHARED_KEY)
            .add(CloudConfigurationConstants.AZURE_ADLS2_OAUTH2_CLIENT_ID)
            .add(CloudConfigurationConstants.AZURE_ADLS2_SAS_TOKEN)
            .add(CloudConfigurationConstants.AZURE_ADLS2_OAUTH2_CLIENT_SECRET)
            .add(CloudConfigurationConstants.GCP_GCS_SERVICE_ACCOUNT_PRIVATE_KEY)
            .add(CloudConfigurationConstants.GCP_GCS_SERVICE_ACCOUNT_PRIVATE_KEY_ID)
            .add(CloudConfigurationConstants.HDFS_PASSWORD)
            .add(CloudConfigurationConstants.HDFS_PASSWORD_DEPRECATED)
            .add(CloudConfigurationConstants.HDFS_KERBEROS_KEYTAB_DEPRECATED)
            .add(CloudConfigurationConstants.HADOOP_KERBEROS_KEYTAB)
            .add(CloudConfigurationConstants.HDFS_KERBEROS_KEYTAB_CONTENT_DEPRECATED)
            .add(CloudConfigurationConstants.HADOOP_KERBEROS_KEYTAB_CONTENT)
            .add(CloudConfigurationConstants.ALIYUN_OSS_ACCESS_KEY)
            .add(CloudConfigurationConstants.ALIYUN_OSS_SECRET_KEY)
            .add(CloudConfigurationConstants.TENCENT_COS_ACCESS_KEY)
            .add(CloudConfigurationConstants.TENCENT_COS_SECRET_KEY)
            .add(CreateRoutineLoadStmt.CONFLUENT_SCHEMA_REGISTRY_URL)
            .add(HdfsFsManager.FS_S3A_ACCESS_KEY)
            .add(HdfsFsManager.FS_S3A_SECRET_KEY)
            .add(HdfsFsManager.FS_KS3_ACCESS_KEY)
            .add(HdfsFsManager.FS_KS3_SECRET_KEY)
            .add(HdfsFsManager.FS_OSS_ACCESS_KEY)
            .add(HdfsFsManager.FS_OSS_SECRET_KEY)
            .add(HdfsFsManager.FS_COS_ACCESS_KEY)
            .add(HdfsFsManager.FS_COS_SECRET_KEY)
            .add(HdfsFsManager.FS_OBS_ACCESS_KEY)
            .add(HdfsFsManager.FS_OBS_SECRET_KEY)
            .add(HdfsFsManager.FS_TOS_ACCESS_KEY)
            .add(HdfsFsManager.FS_TOS_SECRET_KEY)
            .add(LoadStmt.BOS_SECRET_ACCESSKEY)
            .add("password")
            .add("passwd")
            .add("pwd")
            // CREATE / ALTER GROUP PROVIDER carries these in plain text in the statement itself,
            // which is what lands in the audit log. (The security integration equivalents,
            // authentication_ldap_simple_*_pwd and client_secret, come in with SENSITIVE_KEY above.)
            .add(LDAPGroupProvider.LDAP_PROP_ROOT_PWD_KEY)
            .add(LDAPGroupProvider.LDAP_SSL_CONN_TRUST_STORE_PWD)
            .add("property.sasl.password")
            .add("broker.password")
            .build();

    // Lowercase set for O(1) lookup (case-insensitive matching)
    private static final Set<String> CREDENTIAL_KEYS_LOWERCASE = new HashSet<>();

    static {
        for (String key : CREDENTIAL_KEYS) {
            CREDENTIAL_KEYS_LOWERCASE.add(key.toLowerCase(Locale.ROOT));
        }
    }

    // What may stand around "=": spaces and comments
    private static final String TRIVIA = "(?:[\\s\\x{3000}]|--[^\\r\\n]*|/\\*(?:[^*]|\\*+[^*/])*\\*+/)*";

    // A credential key in quotes, "=" and its value. Only the credential keys are matched, so that the pair of
    // another key can't take the quote that starts a credential key. The tokens don't show a pair in text that
    // doesn't parse or in SQL inside a string literal, where the quotes can be escaped.
    private static final Pattern KEY_VALUE_PATTERN = Pattern.compile(
            "([\"']\\s*(?i:" + CREDENTIAL_KEYS.stream()
                    .map(Pattern::quote)
                    .collect(Collectors.joining("|")) + ")\\s*\\\\*[\"'])" +
                    TRIVIA + "=" + TRIVIA +
                    // A quoted value, with doubled quotes. An already masked value is matched alone, so that the text
                    // behind it stays.
                    "(?:'(?:[^'\\\\]|\\\\.|'')*'|\"(?:[^\"\\\\]|\\\\.|\"\")*\"|" + Pattern.quote(CredentialMask.SHORT) +
                    "|[^,()\\n]*)",
            Pattern.DOTALL
    );

    private static final Pattern IDENTIFIED_BY_PATTERN = Pattern.compile(
            "(IDENTIFIED\\s+BY\\s+(?:PASSWORD\\s+)?)" +
                    "(?:'((?:[^'\\\\]|\\\\.)*)'|\"((?:[^\"\\\\]|\\\\.)*)\")",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL | Pattern.MULTILINE
    );

    private static final Pattern IDENTIFIED_WITH_PATTERN = Pattern.compile(
            "(IDENTIFIED\\s+WITH\\s+)" +
                    "([^\\s]+)" +
                    "(\\s+(?:BY|AS)\\s+)" +
                    "(?:'((?:[^'\\\\]|\\\\.)*)'|\"((?:[^\"\\\\]|\\\\.)*)\")",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL | Pattern.MULTILINE
    );

    private static final Pattern SET_PASSWORD_PATTERN = Pattern.compile(
            "(SET\\s+PASSWORD(?:\\s+FOR\\s+.+?)?\\s*=\\s*(?:PASSWORD\\s*\\()?)" +
                    "(?:'((?:[^'\\\\]|\\\\.)*)'|\"((?:[^\"\\\\]|\\\\.)*)\")" +
                    "(\\s*\\))?",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL | Pattern.MULTILINE
    );

    private static final String LDAP_SIMPLE_AUTH_PLUGIN = "AUTHENTICATION_LDAP_SIMPLE";

    /**
     * Cheap check for whether {@link #redact(String)} might change the SQL. Used on hot paths (e.g. query profiles)
     * to skip full redaction when the text has no credential-related markers.
     */
    public static boolean mayNeedCredentialRedaction(String sql) {
        if (sql == null || sql.isEmpty()) {
            return false;
        }
        // The parser drops backslashes in names.
        String lower = sql.toLowerCase(Locale.ROOT).replace("\\", "");
        for (String key : CREDENTIAL_KEYS_LOWERCASE) {
            if (lower.indexOf(key) >= 0) {
                return true;
            }
        }
        // "password" is already in CREDENTIAL_KEYS_LOWERCASE, so "set password"
        // (with any whitespace) is caught by the loop above. Only "identified"
        // needs a separate check — a single keyword avoids false negatives from
        // whitespace variations like IDENTIFIED\nBY or IDENTIFIED\tWITH.
        return lower.contains("identified");
    }

    /**
     * Redact sensitive credentials from SQL string.
     *
     * @param sql the SQL string that may contain credentials
     * @return the SQL string with credentials redacted
     */
    public static String redact(String sql) {
        if (sql == null || sql.isEmpty()) {
            return sql;
        }

        // Fast path: most statements carry no credentials. Skip the regex passes (and their
        // StringBuilder allocations) entirely when there is no credential marker. This guards the
        // hot audit path (ConnectProcessor.formatStmt redacts every statement as defense in depth),
        // which is otherwise re-run on every prepared-statement execution and shows up as FE CPU.
        if (!mayNeedCredentialRedaction(sql)) {
            return sql;
        }

        sql = redactByTokens(sql, false);
        sql = KEY_VALUE_PATTERN.matcher(sql).replaceAll("$1 = " + CredentialMask.SHORT);
        sql = redactSqlCredentialClause(sql, IDENTIFIED_BY_PATTERN, 1, 2, 3);
        sql = redactIdentifiedWithClause(sql);
        sql = redactSqlCredentialClause(sql, SET_PASSWORD_PATTERN, 1, 2, 3, 4);
        return sql;
    }

    /**
     * Like {@link #redact(String)}, for SQL that parses and is parsed again: a masked value keeps its quotes, and a
     * string literal or a comment that holds a secret is masked as a whole. Everything else stays as it is.
     */
    public static String redactKeepingSyntax(String sql) {
        return mayNeedCredentialRedaction(sql) ? redactByTokens(sql, true) : sql;
    }

    private static boolean redactionChanges(String text) {
        return !redact(text).equals(text);
    }

    /**
     * The exception to log next to the statement. A parser or analyzer message can quote a secret on its own, where
     * nothing marks it as one, so for a statement that {@link #redact(String)} changes this is a copy that keeps
     * only the class names and the stack traces. Otherwise it is the exception itself.
     */
    public static Throwable redactException(String sql, Throwable error) {
        return Objects.equals(redact(sql), sql) ? error : withoutMessages(error, 16);
    }

    // A chain of causes can be very long or run in a circle, so only the first ones are copied.
    private static Throwable withoutMessages(Throwable error, int causes) {
        Throwable cause = error.getCause();
        if (cause != null) {
            cause = causes > 0 ? withoutMessages(cause, causes - 1) : new Throwable("further causes omitted");
        }
        Throwable copy = new Throwable(error.getClass().getName(), cause);
        copy.setStackTrace(error.getStackTrace());
        return copy;
    }

    // Masks secrets by the tokens of the SQL lexer, which skips comments and spaces exactly as the parser does.
    private static String redactByTokens(String sql, boolean keepSyntax) {
        StarRocksLexer lexer = new StarRocksLexer(new CaseInsensitiveStream(CharStreams.fromString(sql)));
        lexer.removeErrorListeners();
        StringBuilder result = new StringBuilder(sql.length());
        // Token positions count code points: copied is the position in chars of the code point copiedCodePoints.
        int copied = 0;
        int copiedCodePoints = 0;
        // The four tokens before the current one, prev1 the closest
        Token prev1 = new CommonToken(Token.INVALID_TYPE);
        Token prev2 = prev1;
        Token prev3 = prev1;
        Token prev4 = prev1;
        boolean inSet = false;
        boolean inSetPassword = false;
        for (Token token = lexer.nextToken(); token.getType() != Token.EOF; token = lexer.nextToken()) {
            // The position in code points where the replaced text starts
            int start = token.getStartIndex();
            String mask = null;
            if (token.getChannel() != Token.DEFAULT_CHANNEL) {
                // A comment or a hint can hold SQL too.
                if (keepSyntax && redactionChanges(token.getText())) {
                    mask = "/* " + CredentialMask.SHORT + " */";
                }
            } else {
                // "/" and "*" side by side are an unclosed comment: the text can't parse, and the lexer would search
                // for the end of the comment again from every later "/*".
                if (token.getType() == StarRocksLexer.ASTERISK_SYMBOL && prev1.getType() == StarRocksLexer.SLASH_SYMBOL
                        && prev1.getStopIndex() + 1 == token.getStartIndex()) {
                    break;
                }
                if (prev1.getType() == Token.INVALID_TYPE || prev1.getType() == StarRocksLexer.SEMICOLON) {
                    inSet = token.getType() == StarRocksLexer.SET;
                    inSetPassword = false;
                } else if (inSet && token.getType() == StarRocksLexer.PASSWORD
                        && (prev1.getType() == StarRocksLexer.SET || ",".equals(prev1.getText()))) {
                    inSetPassword = true;
                } else if (inSet && ",".equals(token.getText())) {
                    inSetPassword = false;
                }

                if (isString(token)) {
                    // <name> = <value>. A property follows "(" or ","; a comparison in a predicate must keep its result.
                    boolean isValue = prev1.getType() == StarRocksLexer.EQ && isString(prev2)
                            && isCredentialName(prev2.getText())
                            && (!keepSyntax || "(".equals(prev3.getText()) || ",".equals(prev3.getText()));
                    if (isValue && !keepSyntax) {
                        start = prev2.getStopIndex() + 1;
                        mask = " = " + CredentialMask.SHORT;
                    } else if (isValue || isIdentifiedPassword(prev1, prev2, prev3, prev4)
                            // SET PASSWORD [FOR <user>] = [PASSWORD (] <password>
                            || inSetPassword && (prev1.getType() == StarRocksLexer.EQ
                                    || prev2.getType() == StarRocksLexer.PASSWORD && prev3.getType() == StarRocksLexer.EQ)
                            // SQL inside the literal
                            || keepSyntax && (redactionChanges(token.getText())
                                    || redactionChanges(token.getText().substring(1, token.getText().length() - 1)))) {
                        char quote = token.getText().charAt(0);
                        mask = quote + CredentialMask.SHORT + quote;
                    }
                }
                prev4 = prev3;
                prev3 = prev2;
                prev2 = prev1;
                prev1 = token;
            }
            if (mask != null) {
                int end = sql.offsetByCodePoints(copied, start - copiedCodePoints);
                result.append(sql, copied, end).append(mask);
                copied = sql.offsetByCodePoints(end, token.getStopIndex() + 1 - start);
                copiedCodePoints = token.getStopIndex() + 1;
            }
        }
        return result.append(sql, copied, sql.length()).toString();
    }

    // Whether the string after these tokens is the password of IDENTIFIED BY [PASSWORD] or of
    // IDENTIFIED WITH <plugin> (BY | AS). The LDAP plugin takes a distinguished name, not a password.
    private static boolean isIdentifiedPassword(Token prev1, Token prev2, Token prev3, Token prev4) {
        if (prev1.getType() == StarRocksLexer.PASSWORD) {
            return prev2.getType() == StarRocksLexer.BY && prev3.getType() == StarRocksLexer.IDENTIFIED;
        }
        if (prev1.getType() == StarRocksLexer.BY && prev2.getType() == StarRocksLexer.IDENTIFIED) {
            return true;
        }
        return (prev1.getType() == StarRocksLexer.BY || prev1.getType() == StarRocksLexer.AS)
                && prev3.getType() == StarRocksLexer.WITH && prev4.getType() == StarRocksLexer.IDENTIFIED
                && !LDAP_SIMPLE_AUTH_PLUGIN.equalsIgnoreCase(prev2.getText());
    }

    private static boolean isString(Token token) {
        return token.getType() == StarRocksLexer.SINGLE_QUOTED_TEXT || token.getType() == StarRocksLexer.DOUBLE_QUOTED_TEXT;
    }

    // The name as the parser reads it: unescaped, and trimmed as a property key is.
    private static boolean isCredentialName(String quotedName) {
        return CREDENTIAL_KEYS_LOWERCASE.contains(AstBuilder.escapeBackSlash(quotedName.substring(1, quotedName.length() - 1))
                .trim().toLowerCase(Locale.ROOT));
    }

    private static String redactIdentifiedWithClause(String sql) {
        Matcher matcher = IDENTIFIED_WITH_PATTERN.matcher(sql);
        StringBuilder result = new StringBuilder(sql.length() + 32);
        int lastEnd = 0;
        while (matcher.find()) {
            result.append(sql, lastEnd, matcher.start());

            String plugin = matcher.group(2);
            if (LDAP_SIMPLE_AUTH_PLUGIN.equalsIgnoreCase(plugin)) {
                result.append(sql, matcher.start(), matcher.end());
            } else {
                result.append(matcher.group(1)).append(plugin).append(matcher.group(3));
                if (matcher.group(4) != null) {
                    result.append('\'').append(CredentialMask.SHORT).append('\'');
                } else if (matcher.group(5) != null) {
                    result.append('"').append(CredentialMask.SHORT).append('"');
                } else {
                    result.append(CredentialMask.SHORT);
                }
            }
            lastEnd = matcher.end();
        }

        result.append(sql, lastEnd, sql.length());
        return result.toString();
    }

    private static String redactSqlCredentialClause(String sql, Pattern pattern,
                                                    int prefixGroup, int singleQuotedGroup, int doubleQuotedGroup) {
        return redactSqlCredentialClause(sql, pattern, prefixGroup, singleQuotedGroup, doubleQuotedGroup, 0);
    }

    private static String redactSqlCredentialClause(String sql, Pattern pattern, int prefixGroup,
                                                    int singleQuotedGroup, int doubleQuotedGroup, int suffixGroup) {
        Matcher matcher = pattern.matcher(sql);
        StringBuilder result = new StringBuilder(sql.length() + 32);
        int lastEnd = 0;
        while (matcher.find()) {
            result.append(sql, lastEnd, matcher.start());

            result.append(matcher.group(prefixGroup));
            if (matcher.group(singleQuotedGroup) != null) {
                result.append('\'').append(CredentialMask.SHORT).append('\'');
            } else if (matcher.group(doubleQuotedGroup) != null) {
                result.append('"').append(CredentialMask.SHORT).append('"');
            } else {
                result.append(CredentialMask.SHORT);
            }
            if (suffixGroup > 0 && matcher.group(suffixGroup) != null) {
                result.append(matcher.group(suffixGroup));
            }
            lastEnd = matcher.end();
        }

        result.append(sql, lastEnd, sql.length());
        return result.toString();
    }
}
