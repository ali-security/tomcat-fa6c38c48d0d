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

import java.lang.reflect.Field;
import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.CloseNowException;

public class TestHttp2UpgradeHandlerBacklog {

    private Http2UpgradeHandler handler;


    @Test
    public void testResetStreamRemovedFromBacklog() throws Exception {
        handler = createHandlerWithEmptyConnectionWindow();
        Stream stream3 = createStream(3);

        Reservation reservation3 = reserve(stream3, 1024);

        stream3.receiveReset(Http2Error.CANCEL.getCode());
        reservation3.waitForCloseNow();

        Assert.assertFalse(getBackLogStreams().containsKey(stream3));
        Assert.assertEquals(0, getBackLogSize());
    }


    @Test
    public void testResetStreamPrunedBeforeCleanUp() throws Exception {
        handler = createHandlerWithEmptyConnectionWindow();
        handler.setMaxConcurrentStreams(1);
        Stream stream3 = createStream(3);

        Reservation reservation3 = reserve(stream3, 1024);

        synchronized (stream3.getConnectionAllocationLock()) {
            stream3.receiveReset(Http2Error.CANCEL.getCode());
            for (int i = 5; i <= 21; i += 2) {
                createStream(i);
            }
            Assert.assertNull(handler.getStream(3, false));
            Assert.assertTrue(getBackLogStreams().containsKey(stream3));
        }
        reservation3.waitForCloseNow();

        Assert.assertFalse(getBackLogStreams().containsKey(stream3));
        Assert.assertEquals(0, getBackLogSize());
    }


    @Test
    public void testResetStreamUnusedAllocationReleased() throws Exception {
        handler = createHandlerWithEmptyConnectionWindow();
        Stream stream3 = createStream(3);
        Stream stream5 = createStream(5);
        handler.reprioritise(3, 0, false, Constants.DEFAULT_WEIGHT);
        handler.reprioritise(5, 0, false, Constants.DEFAULT_WEIGHT);

        Reservation reservation3 = reserve(stream3, 2048);
        Reservation reservation5 = reserve(stream5, 2048);

        synchronized (stream3.getConnectionAllocationLock()) {
            handler.incrementWindowSize(1024);
            Assert.assertEquals(512, reservation5.waitForAllocation());
            stream3.receiveReset(Http2Error.CANCEL.getCode());
        }
        reservation3.waitForCloseNow();

        Assert.assertEquals(0, getBackLogSize());
        Assert.assertEquals(512, handler.getWindowSize());

        Reservation reservation5b = new Reservation(stream5, 1536);
        reservation5b.start();
        Assert.assertEquals(512, reservation5b.waitForAllocation());
    }


    @Test
    public void testResetParentOfBackloggedStream() throws Exception {
        handler = createHandlerWithEmptyConnectionWindow();
        Stream stream3 = createStream(3);
        Stream stream5 = createStream(5);
        handler.reprioritise(3, 0, false, Constants.DEFAULT_WEIGHT);
        handler.reprioritise(5, 3, false, Constants.DEFAULT_WEIGHT);

        Reservation reservation3 = reserve(stream3, 1024);
        Reservation reservation5 = reserve(stream5, 1024);

        stream3.receiveReset(Http2Error.CANCEL.getCode());
        reservation3.waitForCloseNow();
        Assert.assertEquals(1024, getBackLogSize());

        handler.incrementWindowSize(512);
        Assert.assertEquals(512, reservation5.waitForAllocation());
    }


    private static Http2UpgradeHandler createHandlerWithEmptyConnectionWindow() {
        Http2UpgradeHandler result = new Http2UpgradeHandler(null, null);
        result.decrementWindowSize((int) result.getWindowSize());
        Assert.assertEquals(0, result.getWindowSize());
        return result;
    }


    private Stream createStream(int streamId) throws Exception {
        return (Stream) handler.headersStart(streamId, true);
    }


    private Reservation reserve(Stream stream, int size) throws Exception {
        Reservation reservation = new Reservation(stream, size);
        reservation.start();
        long end = System.nanoTime() + 10000000000L;
        while (reservation.getState() != Thread.State.TIMED_WAITING &&
                reservation.getState() != Thread.State.WAITING) {
            Assert.assertTrue("Reservation did not wait in the backlog", System.nanoTime() < end);
            Assert.assertTrue("Reservation completed without waiting", reservation.isAlive());
            Thread.sleep(10);
        }
        return reservation;
    }


    private Map<AbstractStream,int[]> getBackLogStreams() throws Exception {
        Field field = Http2UpgradeHandler.class.getDeclaredField("backLogStreams");
        field.setAccessible(true);
        synchronized (handler) {
            @SuppressWarnings("unchecked")
            Map<AbstractStream,int[]> backLogStreams = (Map<AbstractStream,int[]>) field.get(handler);
            return new HashMap<>(backLogStreams);
        }
    }


    private long getBackLogSize() throws Exception {
        Field field = Http2UpgradeHandler.class.getDeclaredField("backLogSize");
        field.setAccessible(true);
        synchronized (handler) {
            return field.getLong(handler);
        }
    }


    private class Reservation extends Thread {

        private final Stream stream;
        private final int size;
        private volatile int allocation = -1;
        private volatile Throwable throwable;

        Reservation(Stream stream, int size) {
            this.stream = stream;
            this.size = size;
            setDaemon(true);
        }

        @Override
        public void run() {
            try {
                allocation = handler.reserveWindowSize(stream, size);
            } catch (Throwable t) {
                throwable = t;
            }
        }

        int waitForAllocation() throws InterruptedException {
            join(10000);
            Assert.assertFalse("Reservation still waiting", isAlive());
            Assert.assertNull(throwable);
            return allocation;
        }

        void waitForCloseNow() throws InterruptedException {
            join(10000);
            Assert.assertFalse("Reservation still waiting", isAlive());
            Assert.assertTrue(String.valueOf(throwable), throwable instanceof CloseNowException);
        }
    }
}
