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
package org.apache.tomcat.util.net;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.Context;
import org.apache.catalina.Lifecycle;
import org.apache.catalina.LifecycleEvent;
import org.apache.catalina.LifecycleListener;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.core.AprLifecycleListener;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.jni.Library;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.codec.binary.Base64;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;

/*
 * Except with the APR/native connector (which uses PEM files), the server key
 * may be loaded from a Java key store. With OpenSSL, the CRL must be applied
 * whether the server key is held in PEM files or in a Java key store.
 *
 * The client certificates and the CRL used here are issued by a dedicated test
 * CA, see keystore-info.txt.
 */
@RunWith(Parameterized.class)
public class TestCrlSupport extends TomcatBaseTest {

    private static final String SSL_DIR = "test/org/apache/tomcat/util/net/";
    private static final String LOCALHOST_JKS = SSL_DIR + "localhost.jks";
    private static final String LOCALHOST_CERT_PEM = SSL_DIR + "localhost-cert.pem";
    private static final String LOCALHOST_KEY_PEM = SSL_DIR + "localhost-key.pem";
    private static final String CRL_CA_CERT_PEM = SSL_DIR + "crl-ca-cert.pem";
    private static final String CRL_PEM = SSL_DIR + "crl-ca-crl.pem";
    private static final String CLIENT_VALID_PEM = SSL_DIR + "user-crl-valid.pem";
    private static final String CLIENT_REVOKED_PEM = SSL_DIR + "user-crl-revoked.pem";
    private static final String JKS_PASS = "changeit";

    private static final String JSSE_IMPLEMENTATION =
            "org.apache.tomcat.util.net.jsse.JSSEImplementation";
    private static final String OPENSSL_IMPLEMENTATION =
            "org.apache.tomcat.util.net.openssl.OpenSSLImplementation";

    private static final Boolean[] booleans = { Boolean.FALSE, Boolean.TRUE };

    @Parameters(name = "{0} with OpenSSL trust {2}, server certificate from PEM {4}, " +
            "revoked cert {5}, CRL {6}")
    public static Collection<Object[]> parameters() {
        // The APR/native connector always uses OpenSSL with the server
        // certificate in PEM files and OpenSSL trust
        String protocol = System.getProperty("tomcat.test.protocol");
        boolean apr = protocol != null && protocol.contains("Apr");

        List<Object[]> parameterSets = new ArrayList<>();
        for (Boolean clientCertificateIsRevoked : booleans) {
            for (Boolean crlIsConfigured : booleans) {
                if (!apr) {
                    parameterSets.add(new Object[] { "JSSE", Boolean.FALSE, Boolean.FALSE,
                            JSSE_IMPLEMENTATION, Boolean.FALSE, clientCertificateIsRevoked,
                            crlIsConfigured });
                    parameterSets.add(new Object[] { "JSSE", Boolean.FALSE, Boolean.FALSE,
                            JSSE_IMPLEMENTATION, Boolean.TRUE, clientCertificateIsRevoked,
                            crlIsConfigured });
                    // Server key from a key store, client certificates checked by
                    // the JSSE trust manager configured from the trust store
                    parameterSets.add(new Object[] { "OpenSSL", Boolean.TRUE, Boolean.FALSE,
                            OPENSSL_IMPLEMENTATION, Boolean.FALSE, clientCertificateIsRevoked,
                            crlIsConfigured });
                }
                // Server key from PEM files, client certificates checked by OpenSSL
                parameterSets.add(new Object[] { "OpenSSL", Boolean.TRUE, Boolean.TRUE,
                        OPENSSL_IMPLEMENTATION, Boolean.TRUE, clientCertificateIsRevoked,
                        crlIsConfigured });
            }
        }

        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public boolean useOpenSSLTrust;

    @Parameter(3)
    public String sslImplementationName;

    @Parameter(4)
    public boolean serverCertificateFromPem;

    @Parameter(5)
    public boolean clientCertificateIsRevoked;

    /*
     * The dedicated CRL test CA has no empty CRL. Running without a CRL is
     * used instead of an empty CRL to show that a revoked client certificate is
     * only rejected because of the configured CRL.
     */
    @Parameter(6)
    public boolean crlIsConfigured;

    private CrlRecordingSSLHostConfig sslHostConfig;


    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();
        Connector connector = tomcat.getConnector();

        // The APR/native connector always uses OpenSSL and TomcatBaseTest has
        // already configured the native library for it
        if (!connector.getProtocolHandlerClassName().contains("Apr")) {
            if (useOpenSSL) {
                Assume.assumeTrue("OpenSSL (tomcat-native) is not available",
                        NativeLibraryInitializer.isAvailable());
                tomcat.getServer().addLifecycleListener(new NativeLibraryInitializer());
            }
            connector.setAttribute("sslImplementationName", sslImplementationName);
        }

        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));

        sslHostConfig = new CrlRecordingSSLHostConfig();
        SSLHostConfigCertificate certificate =
                new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        connector.addSslHostConfig(sslHostConfig);

        sslHostConfig.setSslProtocol("tls");
        // Request the client certificate in the initial handshake so the test
        // does not depend on renegotiation support
        sslHostConfig.setCertificateVerification("required");

        // Server certificate (issued by the standard test CA)
        if (serverCertificateFromPem) {
            certificate.setCertificateFile(new File(LOCALHOST_CERT_PEM).getAbsolutePath());
            certificate.setCertificateKeyFile(new File(LOCALHOST_KEY_PEM).getAbsolutePath());
        } else {
            certificate.setCertificateKeystoreFile(new File(LOCALHOST_JKS).getAbsolutePath());
        }

        // Client certificate trust (the CRL test CA)
        if (useOpenSSLTrust) {
            sslHostConfig.setCaCertificateFile(new File(CRL_CA_CERT_PEM).getAbsolutePath());
        } else {
            KeyStore trustStore = KeyStore.getInstance("JKS");
            trustStore.load(null, null);
            trustStore.setCertificateEntry("ca", readCertificates(CRL_CA_CERT_PEM).get(0));
            sslHostConfig.setTrustStore(trustStore);
        }

        // Configure the CRL. It revokes the user-crl-revoked certificate.
        if (crlIsConfigured) {
            sslHostConfig.setCertificateRevocationListFile(new File(CRL_PEM).getAbsolutePath());
        }

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "simple", new TesterSupport.SimpleServlet());
        ctx.addServletMappingDecoded("/", "simple");
    }


    @Test
    public void testCrlClient() throws Exception {
        if (clientCertificateIsRevoked) {
            configureClientSsl(CLIENT_REVOKED_PEM);
        } else {
            configureClientSsl(CLIENT_VALID_PEM);
        }

        getTomcatInstance().start();

        boolean expectRejected = clientCertificateIsRevoked && crlIsConfigured;
        if (expectRejected && useOpenSSLTrust) {
            /*
             * Seal: When OpenSSL itself verifies the client certificate, the CRL
             * is only checked by tomcat-native 1.2.17 onwards (BZ 62094). Older
             * tomcat-native versions accept a revoked client certificate even
             * with a PEM server certificate, where the CRL configuration is
             * unchanged by this fix. testCrlIsPassedToOpenSSL() checks that the
             * CRL is passed to OpenSSL for every configuration.
             */
            Assume.assumeTrue("tomcat-native " + getNativeVersion() +
                    " does not check CRLs (BZ 62094, fixed in 1.2.17)",
                    isNativeCrlCheckSupported());
        }

        String body;
        try {
            ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
            body = res.toString();
        } catch (IOException e) {
            // May be observed when client certificate is rejected
            body = "FAILED";
        }

        if (expectRejected) {
            Assert.assertFalse(body, body.startsWith("OK"));
        } else {
            Assert.assertEquals("OK", body);
        }
    }


    /*
     * The CRL configuration must be passed to the TLS implementation however
     * the server certificate is configured. With OpenSSL, the CRL used to be
     * passed to the native SSL context only when the server certificate and key
     * were provided as PEM files. With a key store it was silently ignored.
     */
    @Test
    public void testCrlIsPassedToOpenSSL() throws Exception {
        configureClientSsl(CLIENT_VALID_PEM);

        getTomcatInstance().start();

        if (useOpenSSL) {
            Long openSslContext = sslHostConfig.getOpenSslContext();
            Assert.assertNotNull("OpenSSL context was not initialised", openSslContext);
            Assert.assertNotEquals("OpenSSL context was not initialised",
                    0, openSslContext.longValue());
            // Only the native (OpenSSL) configuration reads the CRL path
            Assert.assertTrue("The CRL configuration was not passed to OpenSSL",
                    sslHostConfig.crlPathRead);
        } else {
            Assert.assertTrue("The CRL configuration was not passed to JSSE",
                    sslHostConfig.crlFileRead);
        }
    }


    private static boolean isNativeCrlCheckSupported() {
        int version = Library.TCN_MAJOR_VERSION * 1000 + Library.TCN_MINOR_VERSION * 100 +
                Library.TCN_PATCH_VERSION;
        return version >= 1217;
    }


    private static String getNativeVersion() {
        return Library.TCN_MAJOR_VERSION + "." + Library.TCN_MINOR_VERSION + "." +
                Library.TCN_PATCH_VERSION;
    }


    private static void configureClientSsl(String clientPem) throws Exception {
        List<Certificate> chain = readCertificates(clientPem);
        KeyStore keyStore = KeyStore.getInstance("JKS");
        keyStore.load(null, null);
        keyStore.setKeyEntry("client", readPrivateKey(clientPem), JKS_PASS.toCharArray(),
                chain.toArray(new Certificate[chain.size()]));
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(
                KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, JKS_PASS.toCharArray());

        // Use TLSv1.2 so a rejected client certificate always fails the handshake
        SSLContext sc = SSLContext.getInstance(Constants.SSL_PROTO_TLSv1_2);
        sc.init(kmf.getKeyManagers(), TesterSupport.getTrustManagers(), null);
        HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
    }


    private static List<Certificate> readCertificates(String path) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        List<Certificate> result = new ArrayList<>();
        for (byte[] der : readPemParts(path, "CERTIFICATE")) {
            result.add(factory.generateCertificate(new ByteArrayInputStream(der)));
        }
        return result;
    }


    private static PrivateKey readPrivateKey(String path) throws Exception {
        List<byte[]> keys = readPemParts(path, "PRIVATE KEY");
        Assert.assertEquals(1, keys.size());
        return KeyFactory.getInstance("RSA").generatePrivate(
                new PKCS8EncodedKeySpec(keys.get(0)));
    }


    private static List<byte[]> readPemParts(String path, String type) throws IOException {
        String begin = "-----BEGIN " + type + "-----";
        String end = "-----END " + type + "-----";
        List<byte[]> result = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(path), StandardCharsets.US_ASCII))) {
            StringBuilder content = null;
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (begin.equals(line)) {
                    content = new StringBuilder();
                } else if (end.equals(line)) {
                    if (content != null) {
                        result.add(Base64.decodeBase64(content.toString()));
                    }
                    content = null;
                } else if (content != null) {
                    content.append(line);
                }
            }
        }
        return result;
    }


    /*
     * Records which parts of the CRL configuration are read. Only the native
     * (OpenSSL) configuration reads the CRL path.
     */
    private static class CrlRecordingSSLHostConfig extends SSLHostConfig {

        private static final long serialVersionUID = 1L;

        private volatile boolean crlFileRead = false;
        private volatile boolean crlPathRead = false;

        @Override
        public String getCertificateRevocationListFile() {
            crlFileRead = true;
            return super.getCertificateRevocationListFile();
        }

        @Override
        public String getCertificateRevocationListPath() {
            crlPathRead = true;
            return super.getCertificateRevocationListPath();
        }
    }


    /*
     * Initialises the native library once per JVM (see AprLifecycleListener)
     * but, unlike adding an AprLifecycleListener to the server, never terminates
     * it when the server is destroyed. Terminating the native library while a
     * connection rejected by OpenSSL is still being closed can crash the JVM.
     */
    private static class NativeLibraryInitializer implements LifecycleListener {

        private static final AprLifecycleListener APR_LIFECYCLE_LISTENER;

        static {
            APR_LIFECYCLE_LISTENER = new AprLifecycleListener();
            APR_LIFECYCLE_LISTENER.setSSLRandomSeed("/dev/urandom");
        }

        static boolean isAvailable() {
            return AprLifecycleListener.isAprAvailable();
        }

        @Override
        public void lifecycleEvent(LifecycleEvent event) {
            if (Lifecycle.BEFORE_INIT_EVENT.equals(event.getType())) {
                APR_LIFECYCLE_LISTENER.lifecycleEvent(event);
            }
        }
    }
}
