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
package org.apache.coyote.http11;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.AbstractProtocol;
import org.apache.coyote.Adapter;
import org.apache.coyote.Request;
import org.apache.coyote.Response;
import org.apache.coyote.UpgradeProtocol;
import org.apache.tomcat.util.collections.SynchronizedStack;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileKeepAliveState;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketWrapperBase;

/*
 * Sendfile processing that is passed to the Poller (or equivalent) for
 * completion may complete - with the Processor being released and recycled -
 * before Http11Processor.service() returns. The Processor must still report
 * SENDFILE and the connection handler must not release the Processor a second
 * time else the same Processor is added to the processor cache twice and may
 * then be used for multiple requests at the same time.
 */
public class TestHttp11ProcessorSendfile {

    private static final int BUFFER_SIZE = 8 * 1024;

    private static final String FILE_NAME = "sendfile.txt";
    private static final long FILE_LENGTH = 1024;

    private static final String REQUEST_SENDFILE =
            "GET /sendfile HTTP/1.1\r\n" +
            "Host: localhost\r\n" +
            "\r\n";
    private static final String REQUEST_SENDFILE_CLOSE =
            "GET /sendfile HTTP/1.1\r\n" +
            "Host: localhost\r\n" +
            "Connection: close\r\n" +
            "\r\n";
    private static final String REQUEST_PLAIN =
            "GET /plain HTTP/1.1\r\n" +
            "Host: localhost\r\n" +
            "\r\n";


    @Test
    public void testSendfilePendingKeepAlive() throws Exception {
        doTestSendfile(REQUEST_SENDFILE, SendfileState.PENDING, false, SocketState.SENDFILE);
    }


    @Test
    public void testSendfilePendingConnectionClose() throws Exception {
        doTestSendfile(REQUEST_SENDFILE_CLOSE, SendfileState.PENDING, false, SocketState.SENDFILE);
    }


    @Test
    public void testSendfileCompletesBeforeServiceReturnsKeepAlive() throws Exception {
        doTestSendfile(REQUEST_SENDFILE, SendfileState.PENDING, true, SocketState.SENDFILE);
    }


    @Test
    public void testSendfileCompletesBeforeServiceReturnsConnectionClose() throws Exception {
        doTestSendfile(REQUEST_SENDFILE_CLOSE, SendfileState.PENDING, true, SocketState.SENDFILE);
    }


    @Test
    public void testSendfileDoneKeepAlive() throws Exception {
        doTestSendfile(REQUEST_SENDFILE, SendfileState.DONE, false, SocketState.OPEN);
    }


    @Test
    public void testSendfileDoneConnectionClose() throws Exception {
        doTestSendfile(REQUEST_SENDFILE_CLOSE, SendfileState.DONE, false, SocketState.CLOSED);
    }


    @Test
    public void testSendfileNotRepeatedForPipelinedRequest() throws Exception {
        SendfileAdapter adapter = new SendfileAdapter();
        final Http11Processor processor = createProcessor(adapter);
        TesterSocketWrapper socketWrapper = new TesterSocketWrapper(SendfileState.DONE);
        socketWrapper.addInput(REQUEST_SENDFILE + REQUEST_PLAIN);

        SocketState state = processor.service(socketWrapper);

        Assert.assertEquals(2, adapter.getCount());
        Assert.assertEquals(1, socketWrapper.getSendfileData().size());
        Assert.assertEquals(SocketState.OPEN, state);
    }


    @Test
    public void testProcessorCachedOnceWhenSendfileCompletesBeforeServiceReturns()
            throws Exception {
        Http11NioProtocol protocol = new Http11NioProtocol();
        SendfileAdapter adapter = new SendfileAdapter();
        protocol.setAdapter(adapter);
        final Handler<NioChannel> handler = getHandler(protocol);

        final TesterSocketWrapper socketWrapper = new TesterSocketWrapper(SendfileState.PENDING);
        socketWrapper.addInput(REQUEST_SENDFILE_CLOSE);
        socketWrapper.setSendfileAction(new Runnable() {
            @Override
            public void run() {
                // Simulate the Poller completing the sendfile and closing the
                // (non keep-alive) connection - which releases the Processor -
                // before Http11Processor.service() returns
                handler.release(socketWrapper);
            }
        });

        SocketState state = handler.process(socketWrapper, SocketEvent.OPEN_READ);

        Assert.assertEquals(SocketState.SENDFILE, state);
        Assert.assertEquals(1, adapter.getCount());
        Assert.assertEquals(1, socketWrapper.getSendfileData().size());

        SynchronizedStack<?> recycledProcessors = getRecycledProcessors(handler);
        Assert.assertNotNull(recycledProcessors.pop());
        Assert.assertNull("The Processor was added to the processor cache more than once",
                recycledProcessors.pop());
    }


    @Test
    public void testProcessorReusedAfterKeepAliveSendfile() throws Exception {
        Http11NioProtocol protocol = new Http11NioProtocol();
        SendfileAdapter adapter = new SendfileAdapter();
        protocol.setAdapter(adapter);
        Handler<NioChannel> handler = getHandler(protocol);

        TesterSocketWrapper socketWrapper = new TesterSocketWrapper(SendfileState.PENDING);
        socketWrapper.addInput(REQUEST_SENDFILE);

        SocketState state = handler.process(socketWrapper, SocketEvent.OPEN_READ);
        Assert.assertEquals(SocketState.SENDFILE, state);

        // The sendfile completes and the next request arrives
        socketWrapper.addInput(REQUEST_PLAIN);
        state = handler.process(socketWrapper, SocketEvent.OPEN_READ);

        Assert.assertEquals(SocketState.OPEN, state);
        Assert.assertEquals(2, adapter.getCount());
        Assert.assertEquals(1, socketWrapper.getSendfileData().size());

        SynchronizedStack<?> recycledProcessors = getRecycledProcessors(handler);
        Assert.assertNotNull(recycledProcessors.pop());
        Assert.assertNull("The Processor was added to the processor cache more than once",
                recycledProcessors.pop());
    }


    /*
     * CVE-2017-5647: requests pipelined behind a request served with sendfile
     * must be processed once the sendfile completes rather than the socket
     * simply being returned to the poller to await more data.
     */
    @Test
    public void testSendfileKeepAliveStateOpen() throws Exception {
        doTestSendfileKeepAliveState(REQUEST_SENDFILE, SendfileKeepAliveState.OPEN);
    }


    @Test
    public void testSendfileKeepAliveStatePipelined() throws Exception {
        doTestSendfileKeepAliveState(REQUEST_SENDFILE + REQUEST_PLAIN,
                SendfileKeepAliveState.PIPELINED);
    }


    @Test
    public void testSendfileKeepAliveStateNone() throws Exception {
        doTestSendfileKeepAliveState(REQUEST_SENDFILE_CLOSE, SendfileKeepAliveState.NONE);
    }


    private void doTestSendfileKeepAliveState(String input, SendfileKeepAliveState expected)
            throws Exception {
        SendfileAdapter adapter = new SendfileAdapter();
        Http11Processor processor = createProcessor(adapter);
        TesterSocketWrapper socketWrapper = new TesterSocketWrapper(SendfileState.PENDING);
        socketWrapper.addInput(input);

        SocketState state = processor.service(socketWrapper);

        Assert.assertEquals(SocketState.SENDFILE, state);
        Assert.assertEquals(1, adapter.getCount());
        List<SendfileDataBase> sendfileData = socketWrapper.getSendfileData();
        Assert.assertEquals(1, sendfileData.size());
        Assert.assertEquals(expected, sendfileData.get(0).keepAliveState);
    }


    private void doTestSendfile(String request, SendfileState sendfileState,
            boolean completeBeforeServiceReturns, SocketState expected) throws Exception {
        SendfileAdapter adapter = new SendfileAdapter();
        final Http11Processor processor = createProcessor(adapter);
        TesterSocketWrapper socketWrapper = new TesterSocketWrapper(sendfileState);
        socketWrapper.addInput(request);
        if (completeBeforeServiceReturns) {
            socketWrapper.setSendfileAction(new Runnable() {
                @Override
                public void run() {
                    // Simulate the Poller completing the sendfile and the
                    // Processor being released (and hence recycled) before
                    // Http11Processor.service() returns
                    processor.recycle();
                }
            });
        }

        SocketState state = processor.service(socketWrapper);

        Assert.assertEquals(1, adapter.getCount());
        List<SendfileDataBase> sendfileData = socketWrapper.getSendfileData();
        Assert.assertEquals(1, sendfileData.size());
        Assert.assertEquals(FILE_NAME, sendfileData.get(0).fileName);
        Assert.assertEquals(0, sendfileData.get(0).pos);
        Assert.assertEquals(FILE_LENGTH, sendfileData.get(0).length);
        Assert.assertEquals(expected, state);
    }


    private static Http11Processor createProcessor(Adapter adapter) {
        Http11Processor processor = new Http11Processor(BUFFER_SIZE, new NioEndpoint(),
                BUFFER_SIZE, new HashSet<String>(), BUFFER_SIZE, 2 * 1024 * 1024,
                new HashMap<String,UpgradeProtocol>());
        processor.setAdapter(adapter);
        return processor;
    }


    @SuppressWarnings("unchecked")
    private static Handler<NioChannel> getHandler(AbstractProtocol<NioChannel> protocol)
            throws Exception {
        Method getHandler = AbstractProtocol.class.getDeclaredMethod("getHandler");
        getHandler.setAccessible(true);
        return (Handler<NioChannel>) getHandler.invoke(protocol);
    }


    private static SynchronizedStack<?> getRecycledProcessors(Handler<NioChannel> handler)
            throws Exception {
        Field recycledProcessors = handler.getClass().getDeclaredField("recycledProcessors");
        recycledProcessors.setAccessible(true);
        return (SynchronizedStack<?>) recycledProcessors.get(handler);
    }


    private static class SendfileAdapter implements Adapter {

        private final AtomicInteger count = new AtomicInteger();

        int getCount() {
            return count.get();
        }

        @Override
        public void service(Request req, Response res) throws Exception {
            count.incrementAndGet();
            res.setStatus(200);
            if ("/sendfile".equals(req.requestURI().toString())) {
                res.setContentLength(FILE_LENGTH);
                req.setAttribute(org.apache.coyote.Constants.SENDFILE_FILENAME_ATTR, FILE_NAME);
                req.setAttribute(org.apache.coyote.Constants.SENDFILE_FILE_START_ATTR,
                        Long.valueOf(0));
                req.setAttribute(org.apache.coyote.Constants.SENDFILE_FILE_END_ATTR,
                        Long.valueOf(FILE_LENGTH));
            } else {
                res.setContentLength(0);
            }
        }

        @Override
        public boolean prepare(Request req, Response res) throws Exception {
            return true;
        }

        @Override
        public boolean asyncDispatch(Request req, Response res, SocketEvent status)
                throws Exception {
            return false;
        }

        @Override
        public void log(Request req, Response res, long time) {
        }

        @Override
        public void checkRecycled(Request req, Response res) {
        }

        @Override
        public String getDomain() {
            return null;
        }
    }


    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        private final SendfileState sendfileState;
        private final List<SendfileDataBase> sendfileData = new ArrayList<>();
        private ByteBuffer input = ByteBuffer.allocate(0);
        private Runnable sendfileAction;

        TesterSocketWrapper(SendfileState sendfileState) {
            super(new TesterNioChannel(), new NioEndpoint());
            socketBufferHandler = new SocketBufferHandler(BUFFER_SIZE, BUFFER_SIZE, false);
            this.sendfileState = sendfileState;
        }

        void addInput(String data) {
            byte[] bytes = data.getBytes(StandardCharsets.ISO_8859_1);
            ByteBuffer newInput = ByteBuffer.allocate(input.remaining() + bytes.length);
            newInput.put(input);
            newInput.put(bytes);
            newInput.flip();
            input = newInput;
        }

        void setSendfileAction(Runnable sendfileAction) {
            this.sendfileAction = sendfileAction;
        }

        List<SendfileDataBase> getSendfileData() {
            return sendfileData;
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            // Discard the response
            from.position(from.limit());
        }

        @Override
        protected void populateRemoteHost() {
        }

        @Override
        protected void populateRemoteAddr() {
        }

        @Override
        protected void populateRemotePort() {
        }

        @Override
        protected void populateLocalName() {
        }

        @Override
        protected void populateLocalAddr() {
        }

        @Override
        protected void populateLocalPort() {
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            int n = Math.min(input.remaining(), len);
            input.get(b, off, n);
            return n;
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            int n = Math.min(input.remaining(), to.remaining());
            for (int i = 0; i < n; i++) {
                to.put(input.get());
            }
            return n;
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return input.hasRemaining();
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
        }

        @Override
        public void close() throws IOException {
        }

        @Override
        public boolean isClosed() {
            return false;
        }

        @Override
        public void registerReadInterest() {
        }

        @Override
        public void registerWriteInterest() {
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return new SendfileDataBase(filename, pos, length) {
            };
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            this.sendfileData.add(sendfileData);
            if (sendfileAction != null) {
                sendfileAction.run();
            }
            return sendfileState;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) {
        }

        @Override
        public SSLSupport getSslSupport(String clientCertProvider) {
            return null;
        }
    }


    private static class TesterNioChannel extends NioChannel {

        TesterNioChannel() {
            super(null, null);
        }

        @Override
        public String toString() {
            return "TesterNioChannel";
        }
    }
}
