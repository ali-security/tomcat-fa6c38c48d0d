/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.valves.rewrite;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.Reader;
import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import javax.servlet.ServletContainerInitializer;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.SessionTrackingMode;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.buf.UDecoder;

/*
 * Implementation note:
 *
 * A number of these tests involve the rewrite valve returning a HTTP Location
 * header that include un-encoded UTF-8 bytes. How the HTTP client handles these
 * depends on the default character encoding configured for the JVM running the
 * test. The tests expect the client to be configured with UTF-8 as the default
 * encoding. Use of any other encoding is likely to lead to test failures.
 */
public class TestRewriteValve extends TomcatBaseTest {

    @Test
    public void testNoRewrite() throws Exception {
        doTestRewrite("", "/a/%255A", "/a/%255A");
    }

    @Test
    public void testBackslashPercentSign() throws Exception {
        doTestRewrite("RewriteRule ^(.*) /a/\\%5A", "/", "/a/%5A");
    }

    @Test
    public void testNoopRewrite() throws Exception {
        doTestRewrite("RewriteRule ^(.*) $1", "/a/%255A", "/a/%255A");
    }

    @Test
    public void testPathRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b(.*) /a$1", "/b/%255A", "/a/%255A");
    }

    @Test
    public void testNonNormalizedPathRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /b/../a/$1", "/b/%255A", "/b/../a/%255A");
    }

    @Test
    public void testChainMatch() throws Exception {
        // The first rule matches so the chained (second) rule is applied to the result
        doTestRewrite("RewriteRule ^/a(.*) /b$1 [C]\n" +
                "RewriteRule ^/b(.*) /c$1", "/a/x", "/c/x");
    }

    @Test
    public void testChainHeadNoMatch() throws Exception {
        // The first rule does not match so the whole chain, including the
        // terminal rule that would otherwise match, must be skipped. If the
        // terminal rule were incorrectly applied the request would be rewritten
        // to /W/x.
        doTestRewrite("RewriteRule ^/never(.*) /c$1 [C]\n" +
                "RewriteRule ^/c(.*) /W$1", "/c/x", "/c/x");
    }

    @Test
    public void testChainMiddleNoMatch() throws Exception {
        // The first rule matches but the second (chained) rule does not, so the
        // rest of the chain, including the terminal rule, must be skipped and
        // the result of the first rule is retained. If the terminal rule were
        // incorrectly applied the request would be rewritten to /W/y.
        doTestRewrite("RewriteRule ^/a(.*) /c$1 [C]\n" +
                "RewriteRule ^/nomatch(.*) /x$1 [C]\n" +
                "RewriteRule ^/c(.*) /W$1", "/a/y", "/c/y");
    }

    @Test
    public void testChainToEndNoMatch() throws Exception {
        // The chain runs to the end of the rule set (every rule has the chain
        // flag). The first rule does not match so all the remaining chained
        // rules must be skipped. If the second rule were incorrectly applied
        // the request would be rewritten to /W/x.
        doTestRewrite("RewriteRule ^/never(.*) /x$1 [C]\n" +
                "RewriteRule ^/c(.*) /W$1 [C]", "/c/x", "/c/x");
    }

    @Test
    public void testNextRestartsAtFirstRule() throws Exception {
        // The next flag must restart processing with the first rule. If the
        // first rule were skipped on restart the request would remain at /b/x
        // rather than being rewritten to /c/x.
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1\n" +
                "RewriteRule ^/a/(.*) /b/$1 [N]", "/a/x", "/c/x");
    }

    @Test(timeout = 30000)
    public void testRewriteRuleNextLoopIsBounded() throws Exception {
        // Two next rules [N] rewriting back and forth, never reaching a
        // state at which rewriting stops by itself
        String config = "RewriteRule ^/c/x$ /c/y [N]\n" + "RewriteRule ^/c/y$ /c/x [N]\n";

        // Rewriting must stop after a bounded number of rounds and the
        // request must complete. It must fail closed rather than be
        // dispatched with a URL that the remaining rules have not seen.
        Assert.assertEquals(500, doTestNextRounds(config, "/c/x"));
    }

    @Test(timeout = 30000)
    public void testRewriteRuleNextSelfMatchIsBounded() throws Exception {
        // A next rule [N] at index 0 that matches its own output. The rule
        // is applied again on every round and the URL never changes.
        String config = "RewriteRule ^/c/(.*)$ /c/$1 [N]\n";

        CountingServlet.COUNT.set(0);
        Assert.assertEquals(500, doTestNextRounds(config, "/c/x"));
        // Failing closed means the request is not passed to the servlet
        Assert.assertEquals(0, CountingServlet.COUNT.get());
    }

    private static final String NEXT_THEN_FORBIDDEN =
            "RewriteRule ^/c/a/(.*)$ /c/$1 [N]\n" + "RewriteRule ^/c/secret$ - [F]\n";

    @Test(timeout = 30000)
    public void testRewriteRuleNextWithinBoundThenForbidden() throws Exception {
        // The next rule converges, needing one round per path segment, and
        // the later forbidden rule applies to the final URL
        Assert.assertEquals(403, doTestNextRounds(NEXT_THEN_FORBIDDEN, "/c/" + repeat("a/", 10) + "secret"));
    }

    @Test(timeout = 30000)
    public void testRewriteRuleNextBeyondBoundDoesNotBypassForbidden() throws Exception {
        // Beyond the bound the request must not reach the servlet with a
        // URL that the forbidden rule has not been applied to
        Assert.assertEquals(500, doTestNextRounds(NEXT_THEN_FORBIDDEN, "/c/" + repeat("a/", 1100) + "secret"));
    }

    private static String repeat(String s, int count) {
        StringBuilder sb = new StringBuilder(s.length() * count);
        for (int i = 0; i < count; i++) {
            sb.append(s);
        }
        return sb.toString();
    }

    private int doTestNextRounds(String config, String path) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);
        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "counting", new CountingServlet());
        ctx.addServletMappingDecoded("/c/*", "counting");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        return getUrl("http://localhost:" + getPort() + path, res, null);
    }

    public static class CountingServlet extends TesterServlet {
        private static final long serialVersionUID = 1L;

        static final AtomicInteger COUNT = new AtomicInteger();

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            COUNT.incrementAndGet();
            super.doGet(req, resp);
        }
    }

    @Test
    public void testParseStopsOnReadError() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);
        rewriteValve.setConfiguration("");

        final AtomicInteger readCount = new AtomicInteger();
        Reader failingReader = new Reader() {
            @Override
            public int read(char[] cbuf, int off, int len) throws IOException {
                // Fail a bounded number of times so that a valve that retries
                // after a read error still terminates
                if (readCount.incrementAndGet() > 5) {
                    return -1;
                }
                throw new IOException("Simulated read failure");
            }

            @Override
            public void close() throws IOException {
                // NO-OP
            }
        };

        rewriteValve.parse(new BufferedReader(failingReader));

        // Parsing must stop at the first read error rather than retrying the
        // reader indefinitely
        Assert.assertEquals(1, readCount.get());
    }

    // BZ 57863
    @Test
    public void testRewriteMap01() throws Exception {
        doTestRewrite("RewriteMap mapa org.apache.catalina.valves.rewrite.TesterRewriteMapA\n" +
                "RewriteRule /b/(.*).html$ /c/${mapa:$1}", "/b/a.html", "/c/aa");
    }

    @Test
    public void testRewriteMap02() throws Exception {
        doTestRewrite("RewriteMap mapa org.apache.catalina.valves.rewrite.TesterRewriteMapA\n" +
                "RewriteRule /b/(.*).html$ /c/${mapa:$1|dd}", "/b/x.html", "/c/dd");
    }

    @Test
    public void testRewriteServerVar() throws Exception {
        doTestRewrite("RewriteRule /b/(.*).html$ /c%{SERVLET_PATH}", "/b/x.html", "/c/b/x.html");
    }

    @Test
    public void testRewriteEnvVarAndServerVar() throws Exception {
        System.setProperty("some_variable", "something");
        doTestRewrite("RewriteRule /b/(.*).html$ /c/%{ENV:some_variable}%{SERVLET_PATH}",
                "/b/x.html", "/c/something/b/x.html");
    }

    @Test
    public void testRewriteServerVarAndEnvVar() throws Exception {
        System.setProperty("some_variable", "something");
        doTestRewrite("RewriteRule /b/(.*).html$ /c%{SERVLET_PATH}/%{ENV:some_variable}",
                "/b/x.html", "/c/b/x.html/something");
    }

    @Test
    public void testRewriteMissingCurlyBraceOnVar() throws Exception {
        try {
            doTestRewrite("RewriteRule /b/(.*).html$ /c%_{SERVLET_PATH}", "/b/x.html", "/c");
            Assert.fail("IAE expected.");
        } catch (java.lang.IllegalArgumentException e) {
            // expected as %_{ is invalid
        }
    }

    @Test
    public void testRewriteMissingCurlyBraceOnMapper() throws Exception {
        try {
            doTestRewrite("RewriteRule /b/(.*).html$ /c$_{SERVLET_PATH}", "/b/x.html", "/c");
            Assert.fail("IAE expected.");
        } catch (java.lang.IllegalArgumentException e) {
            // expected as $_{ is invalid
        }
    }

    // https://bz.apache.org/bugzilla/show_bug.cgi?id=60013
    public void testRewriteWithEncoding02() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)$ /c/?param=$1 [L]",
                "/b/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95", "/c/", "param=\u5728\u7EBF\u6D4B\u8BD5");
    }

    @Test
    public void testNonAsciiPath() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1", "/b/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }

    @Test
    public void testNonAsciiPathRedirect() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1 [R]",
                "/b/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }

    @Test
    public void testQueryString() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1", "/b/id=1", "/c", "id=1");
    }

    @Test
    public void testQueryStringRemove() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1?", "/b/d?=1", "/c/d", null);
    }

    @Test
    public void testNonAsciiQueryString() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1",
                "/b/id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c", "id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndPath() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/$1?$2",
                "/b/%E5%9C%A8%E7%BA%BF/id=%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF", "id=%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndRedirect() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c?$1 [R]",
                "/b/id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95",
                "/c", "id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndPathAndRedirect() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/$1?$2 [R]",
                "/b/%E5%9C%A8%E7%BA%BF/id=%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF", "id=%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringWithB() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*)/id=(.*) /c?filename=$1&id=$2 [B]",
                "/b/file01/id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95", "/c",
                "filename=file01&id=%E5%9C%A8%E7%BA%BF%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testNonAsciiQueryStringAndPathAndRedirectWithB() throws Exception {
        // Note the double encoding of the result (httpd produces the same result)
        doTestRewrite("RewriteRule ^/b/(.*)/(.*)/id=(.*) /c/$1?filename=$2&id=$3 [B,R]",
                "/b/%E5%9C%A8%E7%BA%BF/file01/id=%E6%B5%8B%E8%AF%95",
                "/c/%E5%9C%A8%E7%BA%BF",
                "filename=file01&id=%E6%B5%8B%E8%AF%95");
    }


    @Test
    public void testUtf8WithBothQsFlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [B]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,NE]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithBothQsFlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,NE]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithBothQsFlagsBQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [B,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithBothQsFlagsRQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithBothQsFlagsRBQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithBothQsFlagsRNEQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,NE,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithBothQsFlagsRBNEQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,NE,QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", null);
    }


    @Test
    public void testUtf8WithOriginalQsFlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [B]",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R]",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B]",
                "/b/%C2%A1?id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithOriginalQsFlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,NE]",
                "/b/%C2%A1?id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithOriginalQsFlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B,NE]",
                "/b/%C2%A1?id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithRewriteQsFlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [B]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithBothQsFlagsQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [QSA]",
                "/b/%C2%A1/id=%C2%A1?di=%C2%AE", "/c/%C2%A1%C2%A1",
                "id=%C2%A1&di=%C2%AE");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1", "id=%C2%A1");
    }


    @Test
    public void testUtf8WithRewriteQsFlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,NE]",
                "/b/%C2%A1/id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithRewriteQsFlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [R,B,NE]",
                "/b/%C2%A1/id=%C2%A1", null);
    }


    @Test
    public void testUtf8WithRewriteQsFlagsQSA() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*)/(.*) /c/\u00A1$1?$2 [QSA]",
                "/b/%C2%A1/id=%C2%A1", "/c/%C2%A1%C2%A1",
                "id=%C2%A1");
    }


    @Test
    public void testUtf8FlagsNone() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [B]", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsR() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R]", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsRB() throws Exception {
        // Note %C2%A1 == \u00A1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B]", "/b/%C2%A1", "/c/%C2%A1%C2%A1");
    }


    @Test
    public void testUtf8FlagsRNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,NE]", "/b/%C2%A1", null);
    }


    @Test
    public void testUtf8FlagsRBNE() throws Exception {
        // Note %C2%A1 == \u00A1
        // Failing to escape the redirect means UTF-8 bytes in the Location
        // header which will be treated as if they are ISO-8859-1
        doTestRewrite("RewriteRule ^/b/(.*) /c/\u00A1$1 [R,B,NE]", "/b/%C2%A1", null);
    }


    @Test
    public void testFlagsNC() throws Exception {
        // https://bz.apache.org/bugzilla/show_bug.cgi?id=60116
        doTestRewrite("RewriteCond %{QUERY_STRING} a=([a-z]*) [NC]\n"
                + "RewriteRule .* - [E=X-Test:%1]",
                    "/c?a=aAa", "/c", null, "aAa");
    }


    @Test
    public void testHostRewrite() throws Exception {
        // Based on report from users list that ':' was encoded and breaking
        // the redirect
        doTestRewrite("RewriteRule ^/b(.*) http://%{HTTP_HOST}:%{SERVER_PORT}/a$1 [R]",
                "/b/%255A", "/a/%255A");
    }


    @Test
    public void testRedirectEmptyQueryStringDiscardsOriginal() throws Exception {
        // A trailing ? with an empty query string removes the original query
        // string and must not leave a dangling ? in the redirect
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b? [R]", "/redirect/from/a?foo=bar", "/redirect/to/b", 302);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testDefaultRedirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R]", "/redirect/from/a", "/redirect/to/b",
                302);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testTempRedirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=temp]", "/redirect/from/a", "/redirect/to/b",
                302);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testPermanentRedirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=permanent]", "/redirect/from/a", "/redirect/to/b",
                301);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testSeeotherRedirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=seeother]", "/redirect/from/a", "/redirect/to/b",
                303);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void test307Redirect() throws Exception {
         // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            doTestRedirect("RewriteRule ^/from/a$ /to/b [R=307]", "/redirect/from/a", "/redirect/to/b",
                307);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    @Test
    public void testBackReferenceRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b/(rest)?$ /c/$1", "/b/rest", "/c/rest");
    }


    @Test
    public void testEmptyBackReferenceRewrite() throws Exception {
        doTestRewrite("RewriteRule ^/b/(rest)?$ /c/$1", "/b/", "/c/");
    }


    private void doTestRewrite(String config, String request, String expectedURI) throws Exception {
        doTestRewrite(config, request, expectedURI, null);
    }


    private void doTestRewrite(String config, String request, String expectedURI,
            String expectedQueryString) throws Exception {
        doTestRewrite(config, request, expectedURI, expectedQueryString, null);
    }


    private void doTestRewrite(String config, String request, String expectedURI,
            String expectedQueryString, String expectedAttributeValue) throws Exception {

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/a/Z", "snoop");
        ctx.addServletMappingDecoded("/a/%5A", "snoop");
        ctx.addServletMappingDecoded("/c/*", "snoop");
        Tomcat.addServlet(ctx, "default", new DefaultServlet());
        ctx.addServletMappingDecoded("/", "default");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + request, res, null);
        res.setCharset(StandardCharsets.UTF_8);

        if (expectedURI == null) {
            // Rewrite is expected to fail. Probably because invalid characters
            // were written into the request target
            Assert.assertEquals(400, rc);
        } else {
            String body = res.toString();
            RequestDescriptor requestDesc = SnoopResult.parse(body);
            String requestURI = requestDesc.getRequestInfo("REQUEST-URI");
            Assert.assertEquals(expectedURI, requestURI);

            if (expectedQueryString != null) {
                String queryString = requestDesc.getRequestInfo("REQUEST-QUERY-STRING");
                Assert.assertEquals(expectedQueryString, queryString);
            }

            if (expectedAttributeValue != null) {
                String attributeValue = requestDesc.getAttribute("X-Test");
                Assert.assertEquals(expectedAttributeValue, attributeValue);
            }
        }
    }

    /*
     * CVE-2025-55668 - Session fixation in the rewrite valve.
     *
     * When the rewrite valve issues a redirect ([R] flag), the redirect Location
     * must be passed through Response.encodeRedirectURL() so that, when the
     * container is tracking the session via the URL (cookies not usable by the
     * client), the session id is encoded into the Location as a ;jsessionid=
     * path parameter rather than allowing an attacker-supplied session id to be
     * silently reused across the redirect.
     *
     * This test drives a first request that creates a session (returning the id
     * in the URL because the client does not accept cookies), then a second
     * request to a rewrite [R] redirect rule carrying that session id as a URL
     * path parameter. The redirect Location must contain the ;jsessionid= path
     * parameter, proving the redirect went through encodeRedirectURL().
     */
    @Test
    public void testRedirectEncodesSessionId() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("redirect", null);
        // The default context supports both COOKIE and URL session tracking.
        // Because the test client below does not return a session cookie, the
        // session id must be tracked via the URL and therefore encoded into
        // both generated URLs and redirect Location headers.

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration("RewriteRule ^/from/a$ /to/b [R]");

        Tomcat.addServlet(ctx, "session", new SessionCreatingServlet());
        ctx.addServletMappingDecoded("/to/b", "session");

        // Disable following of redirects so we can inspect the Location header
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            tomcat.start();

            // First request: create a session. Because the client does not send
            // the session id back via a cookie, the response encodes it in the
            // body via encodeURL().
            ByteChunk res1 = new ByteChunk();
            int rc1 = getUrl("http://localhost:" + getPort() + "/redirect/to/b", res1, null);
            Assert.assertEquals(200, rc1);
            res1.setCharset(StandardCharsets.UTF_8);
            String body = res1.toString();
            int idx = body.indexOf(";jsessionid=");
            Assert.assertTrue("No session id encoded in first response: " + body, idx != -1);
            String sessionId = body.substring(idx + ";jsessionid=".length()).trim();

            // Second request: hit the [R] redirect rule carrying the session id
            // as a URL path parameter. The redirect Location must be encoded
            // with the session id, proving encodeRedirectURL() was applied.
            ByteChunk res2 = new ByteChunk();
            Map<String, List<String>> resHead = new HashMap<>();
            int rc2 = getUrl(
                    "http://localhost:" + getPort() + "/redirect/from/a;jsessionid=" + sessionId,
                    res2, null, resHead);
            Assert.assertEquals(302, rc2);
            List<String> locations = resHead.get("Location");
            Assert.assertNotNull(locations);
            Assert.assertFalse(locations.isEmpty());
            String redirectURI = locations.get(0);
            Assert.assertTrue("Redirect Location did not encode the session id: " + redirectURI,
                    redirectURI.contains(";jsessionid=" + sessionId));
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }
    }


    /*
     * CVE-2025-55668 - Session fixation in the rewrite valve.
     *
     * When the rewrite valve re-processes a rewritten request, the session
     * information parsed for the original request must not be retained. If it
     * is, a session id supplied in the URL of the original request is used for
     * the rewritten request even when the web application that ends up
     * processing the rewritten request does not permit URL session tracking.
     * That allows an attacker to craft a URL that causes the victim to interact
     * with the target web application in the context of the attacker's session.
     */
    @Test
    public void testRewriteDoesNotRetainRequestedSessionId() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // Original target - supports both COOKIE and URL session tracking
        Context ctxA = tomcat.addContext("/a", null);
        Tomcat.addServlet(ctxA, "sessionA", new SessionIdServlet(false));
        ctxA.addServletMappingDecoded("/x", "sessionA");

        // Rewritten target - only supports COOKIE session tracking
        Context ctxB = tomcat.addContext("/b", null);
        ctxB.addServletContainerInitializer(new CookieOnlySessionTrackingSCI(), null);
        Tomcat.addServlet(ctxB, "sessionB", new SessionIdServlet(false));
        ctxB.addServletMappingDecoded("/x", "sessionB");
        Tomcat.addServlet(ctxB, "createB", new SessionIdServlet(true));
        ctxB.addServletMappingDecoded("/create", "createB");

        RewriteValve rewriteValve = new RewriteValve();
        tomcat.getHost().getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration("RewriteRule ^/a/(.*)$ /b/$1");

        tomcat.start();

        // Attacker obtains a session in the rewritten target
        ByteChunk res1 = new ByteChunk();
        int rc1 = getUrl("http://localhost:" + getPort() + "/b/create", res1, null);
        Assert.assertEquals(200, rc1);
        res1.setCharset(StandardCharsets.UTF_8);
        String attackerSessionId = res1.toString().trim();
        Assert.assertNotEquals("null", attackerSessionId);

        // Victim follows a crafted link with the attacker's session id in the
        // URL. The request is rewritten to a web application that does not
        // accept session ids from the URL so no session must be found.
        ByteChunk res2 = new ByteChunk();
        int rc2 = getUrl("http://localhost:" + getPort() + "/a/x;jsessionid=" + attackerSessionId,
                res2, null);
        Assert.assertEquals(200, rc2);
        res2.setCharset(StandardCharsets.UTF_8);
        String victimSessionId = res2.toString().trim();
        Assert.assertNotEquals("Rewritten request used the attacker's session",
                attackerSessionId, victimSessionId);
        Assert.assertEquals("null", victimSessionId);
    }


    private static class CookieOnlySessionTrackingSCI implements ServletContainerInitializer {

        @Override
        public void onStartup(Set<Class<?>> c, ServletContext ctx) throws ServletException {
            ctx.setSessionTrackingModes(EnumSet.of(SessionTrackingMode.COOKIE));
        }
    }


    private static class SessionIdServlet extends HttpServlet {
        private static final long serialVersionUID = 1L;

        private final boolean create;

        SessionIdServlet(boolean create) {
            this.create = create;
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            HttpSession session = req.getSession(create);
            resp.setContentType("text/plain");
            resp.getWriter().print(session == null ? "null" : session.getId());
        }
    }


    private static class SessionCreatingServlet extends HttpServlet {
        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            // Ensure a session exists so it can be encoded into subsequent URLs
            req.getSession(true);
            resp.setContentType("text/plain");
            // Encode a URL so the client learns the session id when cookies are
            // not in use (URL session tracking).
            resp.getWriter().print(resp.encodeURL("/redirect/to/b"));
        }
    }


    private void doTestRedirect(String config, String request, String expectedURI,
        int expectedStatusCode) throws Exception {

        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("redirect", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "tester", new TesterServlet());
        ctx.addServletMappingDecoded("/from/a", "tester");
        ctx.addServletMappingDecoded("/to/b", "tester");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        Map<String, List<String>> resHead = new HashMap<>();
        int rc = getUrl("http://localhost:" + getPort() + request, res, null, resHead);
        res.setCharset(StandardCharsets.UTF_8);

        if (expectedURI == null) {
            // Rewrite is expected to fail. Probably because invalid characters
            // were written into the request target
            Assert.assertEquals(400, rc);
        } else {
            List<String> locations = resHead.get("Location");
            Assert.assertFalse(locations.isEmpty());
            String redirectURI = locations.get(0);
            Assert.assertEquals(expectedURI, redirectURI);
            Assert.assertEquals(expectedStatusCode, rc);
        }
    }


    @Test
    public void testEncodedUriSimple() throws Exception {
        doTestRewriteWithEncoding("aaa");
    }


    @Test
    public void testEncodedUriEncodedQuestionMark01() throws Exception {
        doTestRewriteWithEncoding("a%3fa");
    }


    @Test
    public void testEncodedUriEncodedQuestionMark02() throws Exception {
        doTestRewriteWithEncoding("%3faa");
    }


    @Test
    public void testEncodedUriEncodedQuestionMark03() throws Exception {
        doTestRewriteWithEncoding("aa%3f");
    }


    @Test
    public void testEncodedUriEncodedQuestionMarkAndQueryString() throws Exception {
        doTestRewriteWithEncoding("a%3fa?b=c", "a%3fa", "b=c");
    }


    @Test
    public void testEncodedUriEncodedSemicolon01() throws Exception {
        doTestRewriteWithEncoding("a%3ba");
    }


    @Test
    public void testEncodedUriEncodedSemicolon02() throws Exception {
        doTestRewriteWithEncoding("%3baa");
    }


    @Test
    public void testEncodedUriEncodedSemicolon03() throws Exception {
        doTestRewriteWithEncoding("aa%3b");
    }


    @Test
    public void testEncodedUriPlus() throws Exception {
        doTestRewriteWithEncoding("a+b");
    }


    @Test
    public void testRewriteProductionPathParameterStripped() throws Exception {
        doTestRewrite("RewriteRule ^/b/(.*) /c/$1;a=1", "/b/d", "/c/d");
    }


    @Test
    public void testEncodedQuestionMarkCannotBypassForbiddenRule() throws Exception {
        doTestRewriteForbiddenBypass("/secret%3f");
    }


    @Test
    public void testEncodedSemicolonCannotBypassForbiddenRule() throws Exception {
        doTestRewriteForbiddenBypass("/secret%3bx");
    }


    private void doTestRewriteForbiddenBypass(String bypassPath) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        tomcat.getHost().getPipeline().addValve(rewriteValve);

        // The first rule blocks direct access, the second rule maps everything else to the application
        rewriteValve.setConfiguration("RewriteRule ^/secret$ - [F]\nRewriteRule ^/(.*)$ /app/$1");

        Tomcat.addServlet(ctx, "secret", new TesterServlet());
        ctx.addServletMappingDecoded("/app/secret", "secret");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/secret", res, null);
        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, rc);

        // Encoded '?' / ';' in the original URI must not be turned into a query string / path parameter by the
        // rewrite and thereby reach the resource protected by the first rule
        res.recycle();
        rc = getUrl("http://localhost:" + getPort() + bypassPath, res, null);
        Assert.assertEquals(HttpServletResponse.SC_NOT_FOUND, rc);
    }


    private void doTestRewriteWithEncoding(String segment) throws Exception {
        doTestRewriteWithEncoding(segment, segment, null);
    }

    private void doTestRewriteWithEncoding(String segment, String expectedSegment, String expectedQueryString)
            throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        tomcat.getHost().getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration("RewriteRule ^/source/(.*)$ /target/$1");

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/target/*", "snoop");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/source/" + segment, res, null);

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        res.setCharset(StandardCharsets.UTF_8);
        String body = res.toString();
        Assert.assertTrue(body, body.contains("REQUEST-URI: /target/" + expectedSegment));
        Assert.assertTrue(body, body.contains("REQUEST-PATH-INFO: /" +
                UDecoder.URLDecode(expectedSegment, "UTF-8", false)));
        Assert.assertTrue(body, body.contains("REQUEST-QUERY-STRING: " + expectedQueryString));
    }

    @Test
    public void testOrCondDoesNotSkipNonOrCond() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(
                "RewriteCond %{HTTP_HOST} localhost [OR]\n" +
                        "RewriteCond %{HTTP_HOST} 127.0.0.1\n" +
                        "RewriteCond %{REQUEST_URI} ^/admin\n" +
                "RewriteRule ^(.*) /blocked$1 [R]");

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/other", "snoop");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc;
        // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            rc = getUrl("http://localhost:" + getPort() + "/other", res, null);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }

        Assert.assertEquals(HttpServletResponse.SC_OK, rc);

        res.setCharset(StandardCharsets.UTF_8);
        String body = res.toString();
        Assert.assertTrue(body, body.contains("REQUEST-URI: /other"));
    }


    @Test
    public void testForbiddenWithoutRewriteSkipsNextValve() throws Exception {
        doTestFinalReplyWithoutRewrite("RewriteRule ^/protected/.* - [F]", HttpServletResponse.SC_FORBIDDEN, null);
    }


    @Test
    public void testGoneWithoutRewriteSkipsNextValve() throws Exception {
        doTestFinalReplyWithoutRewrite("RewriteRule ^/protected/.* - [G]", HttpServletResponse.SC_GONE, null);
    }


    @Test
    public void testRedirectWithoutRewriteSkipsNextValve() throws Exception {
        doTestFinalReplyWithoutRewrite("RewriteRule ^/protected/.* - [R]", HttpServletResponse.SC_FOUND,
                "/protected/secret");
    }


    @Test
    public void testRedirectSameUrlSkipsNextValve() throws Exception {
        doTestFinalReplyWithoutRewrite("RewriteRule ^/protected/(.*)$ /protected/$1 [R=301]",
                HttpServletResponse.SC_MOVED_PERMANENTLY, "/protected/secret");
    }


    private void doTestFinalReplyWithoutRewrite(String config, int expectedStatusCode, String expectedLocation)
            throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(config);

        InvocationCountingServlet servlet = new InvocationCountingServlet();
        Tomcat.addServlet(ctx, "protected", servlet);
        ctx.addServletMappingDecoded("/protected/*", "protected");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        Map<String, List<String>> resHead = new HashMap<>();
        int rc;
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            rc = getUrl("http://localhost:" + getPort() + "/protected/secret", res, resHead);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }

        Assert.assertEquals(expectedStatusCode, rc);
        if (expectedLocation != null) {
            List<String> locations = resHead.get("Location");
            Assert.assertNotNull(locations);
            Assert.assertEquals(expectedLocation, locations.get(0));
        }
        Assert.assertEquals(0, servlet.getInvocationCount());
    }


    private static class InvocationCountingServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final AtomicInteger invocationCount = new AtomicInteger();

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            invocationCount.incrementAndGet();
            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            resp.getWriter().print("PROTECTED");
        }

        public int getInvocationCount() {
            return invocationCount.get();
        }
    }

    @Test
    public void testOrCondSecondMatchDoesNotSkipNonOrCond() throws Exception {
        // The condition after the [OR] matches, the following non-OR
        // condition does not match so the rule must not be applied
        doTestOrCond("RewriteCond %{HTTP_HOST} nomatch [OR]\n" +
                "RewriteCond %{HTTP_HOST} localhost\n" +
                "RewriteCond %{REQUEST_URI} ^/admin\n" +
                "RewriteRule ^(.*) /blocked$1 [R]", false);
    }

    @Test
    public void testOrCondChainDoesNotSkipNonOrCond() throws Exception {
        // (A OR B OR C) AND D where A matches and D does not match
        doTestOrCond("RewriteCond %{HTTP_HOST} localhost [OR]\n" +
                "RewriteCond %{HTTP_HOST} nomatch1 [OR]\n" +
                "RewriteCond %{HTTP_HOST} nomatch2\n" +
                "RewriteCond %{REQUEST_URI} ^/admin\n" +
                "RewriteRule ^(.*) /blocked$1 [R]", false);
    }

    @Test
    public void testOrCondThenNonOrCondMatch() throws Exception {
        // (A OR B) AND C where B and C match so the rule must be applied
        doTestOrCond("RewriteCond %{HTTP_HOST} nomatch [OR]\n" +
                "RewriteCond %{HTTP_HOST} localhost\n" +
                "RewriteCond %{REQUEST_URI} ^/other\n" +
                "RewriteRule ^(.*) /blocked$1 [R]", true);
    }

    @Test
    public void testOrCondFirstMatchThenNonOrCondMatch() throws Exception {
        // (A OR B) AND C where A and C match so the rule must be applied
        doTestOrCond("RewriteCond %{HTTP_HOST} localhost [OR]\n" +
                "RewriteCond %{HTTP_HOST} nomatch\n" +
                "RewriteCond %{REQUEST_URI} ^/other\n" +
                "RewriteRule ^(.*) /blocked$1 [R]", true);
    }

    @Test
    public void testOrCondNoMatch() throws Exception {
        // (A OR B) AND C where neither A nor B match
        doTestOrCond("RewriteCond %{HTTP_HOST} nomatch1 [OR]\n" +
                "RewriteCond %{HTTP_HOST} nomatch2\n" +
                "RewriteCond %{REQUEST_URI} ^/other\n" +
                "RewriteRule ^(.*) /blocked$1 [R]", false);
    }

    private void doTestOrCond(String config, boolean expectRewrite) throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context ctx = tomcat.addContext("", null);

        RewriteValve rewriteValve = new RewriteValve();
        ctx.getPipeline().addValve(rewriteValve);

        rewriteValve.setConfiguration(config);

        Tomcat.addServlet(ctx, "snoop", new SnoopServlet());
        ctx.addServletMappingDecoded("/other", "snoop");

        tomcat.start();

        ByteChunk res = new ByteChunk();
        int rc;
        // Disable the following of redirects for this test only
        boolean originalValue = HttpURLConnection.getFollowRedirects();
        HttpURLConnection.setFollowRedirects(false);
        try {
            rc = getUrl("http://localhost:" + getPort() + "/other", res, null);
        } finally {
            HttpURLConnection.setFollowRedirects(originalValue);
        }

        if (expectRewrite) {
            Assert.assertEquals(HttpServletResponse.SC_FOUND, rc);
        } else {
            Assert.assertEquals(HttpServletResponse.SC_OK, rc);
            res.setCharset(StandardCharsets.UTF_8);
            String body = res.toString();
            Assert.assertTrue(body, body.contains("REQUEST-URI: /other"));
        }
    }
}
