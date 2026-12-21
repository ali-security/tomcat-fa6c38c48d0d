/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.File;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Connector;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;

/**
 * Checks that the HTTP/2 <code>:authority</code> pseudo header is matched
 * against the SSLHostConfig selected by the TLS handshake (strict SNI).
 * <p>
 * The test client does not send SNI (single label host name) so the TLS
 * handshake always uses the default SSLHostConfig. Requests for a virtual host
 * with a different SSLHostConfig - that may, for example, require a client
 * certificate - must be rejected.
 */
public class TestHttp2Sni extends Http2TestBase {

    @Test
    public void testAuthorityUsesDefaultSslHostConfig() throws Exception {
        doTestAuthority(":authority", "localhost", true, true);
    }


    @Test
    public void testAuthorityWithDifferentSslHostConfig() throws Exception {
        doTestAuthority(":authority", "foobar", true, false);
    }


    @Test
    public void testAuthorityWithDifferentSslHostConfigUpperCase() throws Exception {
        // Host names are case insensitive so this is a request for [foobar]
        doTestAuthority(":authority", "FooBar", true, false);
    }


    @Test
    public void testAuthorityWithDifferentSslHostConfigTrailingDot() throws Exception {
        // Absolute host name for [foobar]
        doTestAuthority(":authority", "foobar.", true, false);
    }


    @Test
    public void testAuthorityWithDifferentSslHostConfigStrictSniDisabled() throws Exception {
        doTestAuthority(":authority", "foobar", false, true);
    }


    @Test
    public void testHostUsesDefaultSslHostConfig() throws Exception {
        doTestAuthority("host", "localhost", true, true);
    }


    private void doTestAuthority(String headerName, String authority, boolean strictSni, boolean expectSuccess)
            throws Exception {
        enableHttp2(true);

        Connector connector = getTomcatInstance().getConnector();
        if (!strictSni) {
            Assert.assertTrue(connector.setProperty("strictSni", "false"));
        }

        // Add a dedicated SSLHostConfig for [foobar]
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        if (connector.getProtocolHandlerClassName().contains("Apr")) {
            // The APR/native connector only supports PEM encoded files
            certificate.setCertificateFile(
                    new File("test/org/apache/tomcat/util/net/localhost-cert.pem").getAbsolutePath());
            certificate.setCertificateKeyFile(
                    new File("test/org/apache/tomcat/util/net/localhost-key.pem").getAbsolutePath());
        } else {
            certificate.setCertificateKeystoreFile(
                    new File("test/org/apache/tomcat/util/net/localhost.jks").getAbsolutePath());
            certificate.setCertificateKeystorePassword("changeit");
        }
        sslHostConfig.setHostName("foobar");
        connector.addSslHostConfig(sslHostConfig);

        configureAndStartWebApplication();
        openClientConnection(true);
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);

        List<Header> headers = new ArrayList<>(4);
        headers.add(new Header(":method", "GET"));
        headers.add(new Header(":scheme", "https"));
        headers.add(new Header(":path", "/simple"));
        headers.add(new Header(headerName, authority));

        buildGetRequest(frameHeader, headersPayload, null, headers, 3);
        writeFrame(frameHeader, headersPayload);

        if (expectSuccess) {
            readSimpleGetResponse();
            Assert.assertEquals(getSimpleResponseTrace(3), output.getTrace());
        } else {
            // The request is rejected with a stream error
            parser.readFrame(true);
            Assert.assertEquals("3-RST-[1]\n", output.getTrace());
        }
    }
}
