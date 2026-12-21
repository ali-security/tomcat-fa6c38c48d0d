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

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.concurrent.ExecutionException;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;

import org.junit.Assert;
import org.junit.Test;

/*
 * CVE-2024-38286: a TLS peer that keeps the SSLEngine in the NEED_WRAP state
 * after the initial handshake (e.g. via repeated renegotiation / post-handshake
 * messages) must not be able to make the server queue an unbounded amount of
 * handshake data waiting to be wrapped.
 */
public class TestSecureChannelHandshakeWrap {

    private static final int RECORDS = 200;


    @Test
    public void testNioNeedWrapServicedWhenNoPendingOutput() throws Exception {
        ServerSocketChannel server = ServerSocketChannel.open();
        SocketChannel client = null;
        SocketChannel accepted = null;
        try {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            client = SocketChannel.open(server.getLocalAddress());
            accepted = server.accept();
            accepted.configureBlocking(false);

            SocketBufferHandler bufHandler = new SocketBufferHandler(8192, 8192, false);
            SecureNioChannel channel = new SecureNioChannel(accepted, bufHandler, new NioSelectorPool(), new NioEndpoint());
            channel.reset();
            TesterNeedWrapSSLEngine engine = new TesterNeedWrapSSLEngine();
            channel.sslEngine = engine;
            channel.handshakeComplete = true;

            // Nothing waiting to be written
            channel.netOutBuffer.clear();
            channel.netOutBuffer.flip();
            fillNetInBuffer(channel.netInBuffer, 5);

            channel.read(bufHandler.getReadBuffer());

            Assert.assertEquals(5, engine.unwrapCount);
            // Every NEED_WRAP must have been serviced immediately
            Assert.assertEquals(engine.unwrapCount, engine.wrapCount);
        } finally {
            close(accepted);
            close(client);
            server.close();
        }
    }


    @Test
    public void testNioNeedWrapWithPendingOutput() throws Exception {
        ServerSocketChannel server = ServerSocketChannel.open();
        SocketChannel client = null;
        SocketChannel accepted = null;
        try {
            server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
            client = SocketChannel.open(server.getLocalAddress());
            accepted = server.accept();
            accepted.configureBlocking(false);

            SocketBufferHandler bufHandler = new SocketBufferHandler(8192, 8192, false);
            SecureNioChannel channel = new SecureNioChannel(accepted, bufHandler, new NioSelectorPool(), new NioEndpoint());
            channel.reset();
            TesterNeedWrapSSLEngine engine = new TesterNeedWrapSSLEngine();
            channel.sslEngine = engine;
            channel.handshakeComplete = true;

            // Simulate outbound data that has not yet been written
            channel.netOutBuffer.clear();
            channel.netOutBuffer.put(new byte[10]);
            channel.netOutBuffer.flip();
            fillNetInBuffer(channel.netInBuffer, RECORDS);

            try {
                channel.read(bufHandler.getReadBuffer());
                Assert.fail("Repeated NEED_WRAP with pending output should have been rejected");
            } catch (IOException expected) {
                // Second NEED_WRAP while one is already pending
                Assert.assertEquals(2, engine.unwrapCount);
            }
        } finally {
            close(accepted);
            close(client);
            server.close();
        }
    }


    @Test
    public void testNio2HandshakeWrapQueueLimit() throws Exception {
        SocketBufferHandler bufHandler = new SocketBufferHandler(8192, 8192, false);
        SecureNio2Channel channel = new SecureNio2Channel(bufHandler, new Nio2Endpoint());
        TesterNeedWrapSSLEngine engine = new TesterNeedWrapSSLEngine();
        channel.sslEngine = engine;
        Field f = SecureNio2Channel.class.getDeclaredField("handshakeComplete");
        f.setAccessible(true);
        f.setBoolean(channel, true);

        fillNetInBuffer(channel.netInBuffer, RECORDS);

        try {
            channel.read(bufHandler.getReadBuffer()).get();
            Assert.fail("Unbounded handshake wrap queue should have been rejected");
        } catch (ExecutionException expected) {
            Assert.assertTrue(expected.getCause() instanceof IOException);
            Assert.assertTrue(engine.unwrapCount < RECORDS);
        }
    }


    private static void fillNetInBuffer(ByteBuffer netInBuffer, int count) {
        netInBuffer.clear();
        for (int i = 0; i < count; i++) {
            netInBuffer.put((byte) 'x');
        }
    }


    private static void close(SocketChannel sc) {
        if (sc != null) {
            try {
                sc.close();
            } catch (IOException ignore) {
                // Ignore
            }
        }
    }


    /*
     * Consumes one byte per unwrap() call and always reports that handshake
     * data needs to be wrapped, simulating a peer that keeps triggering
     * handshake messages.
     */
    private static class TesterNeedWrapSSLEngine extends SSLEngine {

        private int unwrapCount = 0;
        private int wrapCount = 0;

        @Override
        public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst)
                throws SSLException {
            wrapCount++;
            return new SSLEngineResult(Status.OK, HandshakeStatus.NOT_HANDSHAKING, 0, 0);
        }

        @Override
        public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length)
                throws SSLException {
            if (!src.hasRemaining()) {
                return new SSLEngineResult(Status.BUFFER_UNDERFLOW, HandshakeStatus.NOT_HANDSHAKING, 0, 0);
            }
            src.get();
            unwrapCount++;
            return new SSLEngineResult(Status.OK, HandshakeStatus.NEED_WRAP, 1, 0);
        }

        @Override
        public Runnable getDelegatedTask() {
            return null;
        }

        @Override
        public void closeInbound() throws SSLException {
        }

        @Override
        public boolean isInboundDone() {
            return false;
        }

        @Override
        public void closeOutbound() {
        }

        @Override
        public boolean isOutboundDone() {
            return false;
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return new String[0];
        }

        @Override
        public String[] getEnabledCipherSuites() {
            return new String[0];
        }

        @Override
        public void setEnabledCipherSuites(String[] suites) {
        }

        @Override
        public String[] getSupportedProtocols() {
            return new String[0];
        }

        @Override
        public String[] getEnabledProtocols() {
            return new String[0];
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
        }

        @Override
        public SSLSession getSession() {
            return null;
        }

        @Override
        public void beginHandshake() throws SSLException {
        }

        @Override
        public HandshakeStatus getHandshakeStatus() {
            return HandshakeStatus.NEED_WRAP;
        }

        @Override
        public void setUseClientMode(boolean mode) {
        }

        @Override
        public boolean getUseClientMode() {
            return false;
        }

        @Override
        public void setNeedClientAuth(boolean need) {
        }

        @Override
        public boolean getNeedClientAuth() {
            return false;
        }

        @Override
        public void setWantClientAuth(boolean want) {
        }

        @Override
        public boolean getWantClientAuth() {
            return false;
        }

        @Override
        public void setEnableSessionCreation(boolean flag) {
        }

        @Override
        public boolean getEnableSessionCreation() {
            return false;
        }
    }
}
