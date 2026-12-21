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
package org.apache.tomcat.util.http;

import org.junit.Assert;
import org.junit.Test;

/*
 * Additional normalization cases, including inputs that must be normalized in linear time.
 */
public class TestRequestUtilNormalizeComplexity {

    @Test
    public void testNormalize28() {
        doTestNormalize("/a//b///c/./d/../e", "/a/b/c/e");
    }

    @Test
    public void testNormalize29() {
        doTestNormalize("/a/b/../../..", null);
    }

    @Test
    public void testNormalize30() {
        doTestNormalize("/a/./../b/.", "/b");
    }

    @Test
    public void testNormalize31() {
        doTestNormalize("//./a//..//b//", "/b/");
    }

    /*
     * Long runs of '/' and many dot segments must be normalized in linear time.
     */
    @Test(timeout = 10000)
    public void testNormalizeManySlashes() {
        StringBuilder sb = new StringBuilder("/a");
        for (int i = 0; i < 500000; i++) {
            sb.append('/');
        }
        sb.append('b');
        doTestNormalize(sb.toString(), "/a/b");
    }

    @Test(timeout = 10000)
    public void testNormalizeManyDotSegments() {
        StringBuilder sb = new StringBuilder("/a");
        for (int i = 0; i < 200000; i++) {
            sb.append("/.");
        }
        for (int i = 0; i < 200000; i++) {
            sb.append("/b/..");
        }
        sb.append("/c");
        doTestNormalize(sb.toString(), "/a/c");
    }


    private static void doTestNormalize(String input, String expected) {
        Assert.assertEquals(expected, RequestUtil.normalize(input));
    }
}
