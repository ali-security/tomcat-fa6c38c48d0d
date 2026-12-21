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
package org.apache.catalina.servlets;

import java.io.File;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * CVE-2019-0232. Command line arguments generated from the query string must
 * not be passed to the CGI script unless explicitly enabled and, when enabled,
 * must match the configured encoded and decoded patterns.
 */
public class TestCGIServletCmdLineArguments extends TomcatBaseTest {

    private static final String CGI_MARKER = "CGI-SCRIPT-EXECUTED";

    private static final String ARGS_SCRIPT_FILE = "args.sh";

    /* The default cmdLineArgumentsDecoded pattern on Windows. */
    private static final String WINDOWS_DEFAULT_DECODED_PATTERN = "[a-zA-Z0-9\\Q-_.\\/:\\E]+";


    @Test
    public void testCmdLineArgumentsDisabledByDefault() throws Exception {
        startCgiServlet(null);

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + ARGS_SCRIPT_FILE +
                "?foo+bar", responseBody, null);

        String body = toString(responseBody);
        Assert.assertEquals(body, 200, rc);
        Assert.assertTrue(body, body.contains(CGI_MARKER));
        Assert.assertTrue(body, body.contains("ARGC=[0]"));
    }


    /*
     * When enabled, valid command line arguments are passed to the CGI script.
     */
    @Test
    public void testCmdLineArgumentsEnabled() throws Exception {
        Map<String,String> initParameters = new HashMap<>();
        initParameters.put("enableCmdLineArguments", "true");
        startCgiServlet(initParameters);

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + ARGS_SCRIPT_FILE +
                "?foo+bar", responseBody, null);

        String body = toString(responseBody);
        Assert.assertEquals(body, 200, rc);
        Assert.assertTrue(body, body.contains(CGI_MARKER));
        Assert.assertTrue(body, body.contains("ARGC=[2]"));
        Assert.assertTrue(body, body.contains("ARG1=[foo]"));
        Assert.assertTrue(body, body.contains("ARG2=[bar]"));
    }


    /*
     * A decoded command line argument that contains characters that may be used
     * to inject commands when Java passes the arguments to the OS (Windows is
     * the known problem case and the Windows default pattern is used here)
     * must cause the request to be rejected and the CGI script must not be
     * executed.
     */
    @Test
    public void testCmdLineArgumentDecodedInjectionRejected() throws Exception {
        // &dir and "&dir in encoded form
        doTestCmdLineArgumentDecodedRejected("%26dir");
        tearDown();
        setUp();
        doTestCmdLineArgumentDecodedRejected("foo+%22%26dir");
        tearDown();
        setUp();
        doTestCmdLineArgumentDecodedRejected("%7Cdir");
        tearDown();
        setUp();
        doTestCmdLineArgumentDecodedRejected("%3Cfoo");
    }


    private void doTestCmdLineArgumentDecodedRejected(String queryString) throws Exception {
        Map<String,String> initParameters = new HashMap<>();
        initParameters.put("enableCmdLineArguments", "true");
        initParameters.put("cmdLineArgumentsDecoded", WINDOWS_DEFAULT_DECODED_PATTERN);
        startCgiServlet(initParameters);

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + ARGS_SCRIPT_FILE +
                "?" + queryString, responseBody, null);

        String body = toString(responseBody);
        Assert.assertEquals("Query string [" + queryString + "] Response body [" + body + "]",
                404, rc);
        Assert.assertFalse(body, body.contains(CGI_MARKER));
    }


    /*
     * Arguments that match the restrictive decoded pattern are still passed.
     */
    @Test
    public void testCmdLineArgumentDecodedAllowed() throws Exception {
        Map<String,String> initParameters = new HashMap<>();
        initParameters.put("enableCmdLineArguments", "true");
        initParameters.put("cmdLineArgumentsDecoded", WINDOWS_DEFAULT_DECODED_PATTERN);
        startCgiServlet(initParameters);

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + ARGS_SCRIPT_FILE +
                "?foo.txt+a%2Fb", responseBody, null);

        String body = toString(responseBody);
        Assert.assertEquals(body, 200, rc);
        Assert.assertTrue(body, body.contains(CGI_MARKER));
        Assert.assertTrue(body, body.contains("ARGC=[2]"));
        Assert.assertTrue(body, body.contains("ARG1=[foo.txt]"));
        Assert.assertTrue(body, body.contains("ARG2=[a/b]"));
    }


    /*
     * An encoded command line argument that does not match the configured
     * cmdLineArgumentsEncoded pattern must cause the request to be rejected.
     */
    @Test
    public void testCmdLineArgumentEncodedRejected() throws Exception {
        Map<String,String> initParameters = new HashMap<>();
        initParameters.put("enableCmdLineArguments", "true");
        initParameters.put("cmdLineArgumentsEncoded", "[a-zA-Z0-9]+");
        startCgiServlet(initParameters);

        ByteChunk responseBody = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi-bin/" + ARGS_SCRIPT_FILE +
                "?foo+%22bar", responseBody, null);

        String body = toString(responseBody);
        Assert.assertEquals(body, 404, rc);
        Assert.assertFalse(body, body.contains(CGI_MARKER));
    }


    private void startCgiServlet(Map<String,String> initParameters) throws Exception {
        // The test script is a shell script
        Assume.assumeFalse("Test requires a POSIX shell", File.separatorChar == '\\');

        Tomcat tomcat = getTomcatInstance();

        File appDir = new File(getTemporaryDirectory(), "cgiargs");
        Assert.assertTrue(appDir.mkdirs());
        addDeleteOnTearDown(appDir);

        File cgiDir = new File(appDir, "WEB-INF/cgi");
        Assert.assertTrue(cgiDir.mkdirs());

        File script = new File(cgiDir, ARGS_SCRIPT_FILE);
        try (FileWriter fw = new FileWriter(script)) {
            fw.write("#!/bin/sh\n");
            fw.write("echo \"Content-Type: text/plain\"\n");
            fw.write("echo \"\"\n");
            fw.write("echo \"" + CGI_MARKER + "\"\n");
            fw.write("echo \"ARGC=[$#]\"\n");
            fw.write("echo \"ARG1=[$1]\"\n");
            fw.write("echo \"ARG2=[$2]\"\n");
        }
        Assert.assertTrue(script.isFile());

        Context ctx = tomcat.addContext("", appDir.getAbsolutePath());
        // The CGI servlet is a restricted servlet
        ctx.setPrivileged(true);

        Wrapper cgi = Tomcat.addServlet(ctx, "cgi", new CGIServlet());
        cgi.addInitParameter("cgiPathPrefix", "WEB-INF/cgi");
        cgi.addInitParameter("executable", "/bin/sh");
        if (initParameters != null) {
            for (Map.Entry<String,String> entry : initParameters.entrySet()) {
                cgi.addInitParameter(entry.getKey(), entry.getValue());
            }
        }
        ctx.addServletMappingDecoded("/cgi-bin/*", "cgi");

        tomcat.start();
    }


    private static String toString(ByteChunk bc) {
        return new String(bc.getBytes(), bc.getStart(), bc.getLength(),
                StandardCharsets.ISO_8859_1);
    }
}
