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
package org.apache.catalina.connector;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterServletContext;

public class TestRequestGetContextPath {

    /*
     * A long run of '/' before the segments that return to the context path must not make the derivation of the
     * context path quadratic (or worse) in the length of the URI.
     */
    @Test(timeout = 10000)
    public void testGetContextPathEncodedManySlashes() {
        StringBuilder sb = new StringBuilder("/x");
        for (int i = 0; i < 100000; i++) {
            sb.append('/');
        }
        sb.append("../test");
        String contextPath = sb.toString();
        doTestGetContextPathEncoded("/test", contextPath + "/foo", contextPath);
    }


    private static void doTestGetContextPathEncoded(String canonicalContextPath, final String requestUri,
            String expected) {
        final String path = canonicalContextPath;
        TesterContext context = new TesterContext();
        context.setServletContext(new TesterServletContext() {
            @Override
            public String getContextPath() {
                return path;
            }
        });

        org.apache.coyote.Request coyoteRequest = new org.apache.coyote.Request();
        coyoteRequest.requestURI().setString(requestUri);

        Request request = new Request();
        request.setConnector(new Connector());
        request.setCoyoteRequest(coyoteRequest);
        request.getMappingData().context = context;
        int slashCount = 0;
        for (int i = 0; i < canonicalContextPath.length(); i++) {
            if (canonicalContextPath.charAt(i) == '/') {
                slashCount++;
            }
        }
        request.getMappingData().contextSlashCount = slashCount;

        Assert.assertEquals(expected, request.getContextPath());
    }
}
