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

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

public class TestTLSClientHelloExtractor {

    @Test
    public void testSni() {
        ByteBuffer clientHello = createClientHello("foobar");
        int position = clientHello.position();
        int limit = clientHello.limit();

        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(clientHello);

        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("foobar", extractor.getSNIValue());
        Assert.assertEquals(position, clientHello.position());
        Assert.assertEquals(limit, clientHello.limit());
    }


    /**
     * An absolute host name is not a valid SNI host name (RFC 6066). It would
     * select a different SSLHostConfig than the equivalent relative host name
     * while being mapped to the same virtual host.
     */
    @Test
    public void testSniTrailingPeriod() {
        ByteBuffer clientHello = createClientHello("foobar.");
        int position = clientHello.position();
        int limit = clientHello.limit();

        try {
            new TLSClientHelloExtractor(clientHello);
            Assert.fail("An SNI host name with a trailing period must not be accepted");
        } catch (IllegalArgumentException expected) {
            Assert.assertTrue(expected.getMessage(), expected.getMessage().contains("[foobar.]"));
        }

        // Whatever happens the buffer is returned to its original state
        Assert.assertEquals(position, clientHello.position());
        Assert.assertEquals(limit, clientHello.limit());
    }


    /*
     * Creates a minimal TLS ClientHello with a single server_name extension.
     * The buffer is left in write mode as that is what the extractor expects.
     */
    private static ByteBuffer createClientHello(String sniHostName) {
        byte[] name = sniHostName.getBytes(StandardCharsets.UTF_8);

        ByteBuffer body = ByteBuffer.allocate(1024);
        // Client version (TLS 1.2)
        body.put((byte) 3).put((byte) 3);
        // Random
        body.put(new byte[32]);
        // Session ID (single byte for length)
        body.put((byte) 0);
        // Cipher suites (2 bytes for length): TLS_RSA_WITH_AES_128_CBC_SHA
        body.putChar((char) 2).putChar((char) 0x002F);
        // Compression methods (single byte for length): null
        body.put((byte) 1).put((byte) 0);
        // Extensions length
        body.putChar((char) (9 + name.length));
        // server_name extension: type and length
        body.putChar((char) 0);
        body.putChar((char) (5 + name.length));
        // Server name list length
        body.putChar((char) (3 + name.length));
        // Name type host_name, length and name
        body.put((byte) 0);
        body.putChar((char) name.length);
        body.put(name);
        body.flip();

        int bodyLength = body.remaining();
        ByteBuffer result = ByteBuffer.allocate(2048);
        // TLS record header: handshake, TLS 1.0, record length
        result.put((byte) 22).put((byte) 3).put((byte) 1);
        result.putChar((char) (4 + bodyLength));
        // Handshake header: client hello, 3 byte length
        result.put((byte) 1);
        result.put((byte) 0).put((byte) (bodyLength >> 8)).put((byte) bodyLength);
        result.put(body);
        return result;
    }
}
