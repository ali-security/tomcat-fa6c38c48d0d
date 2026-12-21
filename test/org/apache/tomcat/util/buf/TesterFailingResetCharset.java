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
package org.apache.tomcat.util.buf;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.CoderResult;

/**
 * Single byte character set (equivalent to ISO-8859-1) where any attempt to
 * reset the decoder or the encoder fails. Used to test that recycling copes
 * with such failures.
 */
public class TesterFailingResetCharset extends Charset {

    public TesterFailingResetCharset() {
        super("X-Tester-Failing-Reset", new String[0]);
    }


    @Override
    public boolean contains(Charset cs) {
        return cs instanceof TesterFailingResetCharset;
    }


    @Override
    public CharsetDecoder newDecoder() {
        return new FailingResetDecoder(this);
    }


    @Override
    public CharsetEncoder newEncoder() {
        return new FailingResetEncoder(this);
    }


    private static class FailingResetDecoder extends CharsetDecoder {

        FailingResetDecoder(Charset cs) {
            super(cs, 1, 1);
        }

        @Override
        protected CoderResult decodeLoop(ByteBuffer in, CharBuffer out) {
            while (in.hasRemaining()) {
                if (!out.hasRemaining()) {
                    return CoderResult.OVERFLOW;
                }
                out.put((char) (in.get() & 0xFF));
            }
            return CoderResult.UNDERFLOW;
        }

        @Override
        protected void implReset() {
            throw new IllegalStateException("Simulated failure to reset decoder");
        }
    }


    private static class FailingResetEncoder extends CharsetEncoder {

        FailingResetEncoder(Charset cs) {
            super(cs, 1, 1);
        }

        @Override
        protected CoderResult encodeLoop(CharBuffer in, ByteBuffer out) {
            while (in.hasRemaining()) {
                if (!out.hasRemaining()) {
                    return CoderResult.OVERFLOW;
                }
                out.put((byte) in.get());
            }
            return CoderResult.UNDERFLOW;
        }

        @Override
        protected void implReset() {
            throw new IllegalStateException("Simulated failure to reset encoder");
        }
    }
}
