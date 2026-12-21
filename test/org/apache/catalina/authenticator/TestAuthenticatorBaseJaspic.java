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
package org.apache.catalina.authenticator;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.message.AuthException;
import javax.security.auth.message.AuthStatus;
import javax.security.auth.message.MessageInfo;
import javax.security.auth.message.MessagePolicy;
import javax.security.auth.message.config.AuthConfigFactory;
import javax.security.auth.message.config.AuthConfigProvider;
import javax.security.auth.message.config.ServerAuthConfig;
import javax.security.auth.message.module.ServerAuthModule;
import javax.servlet.ServletContext;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.jaspic.SimpleAuthConfigProvider;
import org.apache.catalina.realm.GenericPrincipal;
import org.apache.catalina.startup.TesterServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests for the Jakarta Authentication (JASPIC) handling in
 * {@link AuthenticatorBase}.
 */
public class TestAuthenticatorBaseJaspic extends TomcatBaseTest {

    private static final String MODULE_KEY = "org.apache.catalina.authenticator.jaspic.ServerAuthModule.1";

    private static final String MODULE_ID_HEADER = "X-Tester-Module-Id";

    private static final String USER_HEADER = "X-Tester-User";

    private static final String VALID_USER_OPTION = "org.apache.catalina.authenticator.TesterValidUser";

    // The ID of each ServerAuthModule that was initialised
    private static final List<String> INITIALISED_MODULES = new CopyOnWriteArrayList<>();
    // The ID of each ServerAuthModule that cleaned a Subject
    private static final List<String> CLEANED_SUBJECT_MODULES = new CopyOnWriteArrayList<>();

    private final List<String> registrationIDs = new ArrayList<>();


    @Before
    public void clearRecords() {
        INITIALISED_MODULES.clear();
        CLEANED_SUBJECT_MODULES.clear();
    }


    @After
    public void removeRegistration() {
        for (String registrationID : registrationIDs) {
            AuthConfigFactory.getFactory().removeRegistration(registrationID);
        }
        registrationIDs.clear();
    }


    /*
     * CVE-2024-52316. A ServerAuthContext that fails with an exception
     * without setting an HTTP status code must not result in a successful
     * (200) response.
     */
    @Test
    public void testValidateRequestAuthException() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "servlet", new TesterServlet());
        ctx.addServletMappingDecoded("/", "servlet");

        registerProvider(ctx, TesterServerAuthModuleException.class);

        tomcat.start();

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/", bc, null);

        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertNotEquals("OK", bc.toString());
    }


    /*
     * CVE-2026-75973. When several web applications share one
     * SimpleAuthConfigProvider, each one must use its own ServerAuthConfig
     * (and therefore its own ServerAuthModule instances) rather than the one
     * created for the first web application to authenticate a request.
     */
    @Test
    public void testSharedProviderUsesServerAuthConfigOfEachContext() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a");
        Context ctxB = addContext(tomcat, "/b");

        SimpleAuthConfigProvider provider =
                new SimpleAuthConfigProvider(createProperties(TesterServerAuthModuleId.class), null);
        registerProvider(ctxA, provider);
        registerProvider(ctxB, provider);

        tomcat.start();

        String moduleA = doRequest("/a");
        String moduleB = doRequest("/b");

        Assert.assertNotEquals("Web applications must not share a ServerAuthModule", moduleA, moduleB);
    }


    /*
     * CVE-2026-75973. When several web applications share one
     * SimpleAuthConfigProvider, each one must authenticate users with the
     * ServerAuthConfig created for it: a user of /a is not a user of /b.
     */
    @Test
    public void testSharedProviderUsesUsersOfEachContext() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a");
        Context ctxB = addContext(tomcat, "/b");

        tomcat.start();

        Map<String,String> validUsers = new HashMap<>();
        validUsers.put(getAppContext(ctxA), "userA");
        validUsers.put(getAppContext(ctxB), "userB");
        TesterUserAuthConfigProvider provider = new TesterUserAuthConfigProvider(validUsers);
        registerProvider(ctxA, provider);
        registerProvider(ctxB, provider);

        // The first request initialises JASPIC for /a
        Assert.assertEquals(HttpServletResponse.SC_OK, doUserRequest("/a", "userA"));
        // /b must use its own ServerAuthConfig: a user of /a is not a user of /b
        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, doUserRequest("/b", "userA"));
        Assert.assertEquals(HttpServletResponse.SC_OK, doUserRequest("/b", "userB"));
        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, doUserRequest("/a", "userB"));
    }


    /*
     * The ServerAuthConfig, and with it the ServerAuthModule instances, is
     * created once per web application and then re-used.
     */
    @Test
    public void testServerAuthConfigCreatedOncePerContext() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a");
        Context ctxB = addContext(tomcat, "/b");

        SimpleAuthConfigProvider provider =
                new SimpleAuthConfigProvider(createProperties(TesterServerAuthModuleId.class), null);
        registerProvider(ctxA, provider);
        registerProvider(ctxB, provider);

        tomcat.start();

        String moduleA = doRequest("/a");
        String moduleB = doRequest("/b");
        for (int i = 0; i < 3; i++) {
            Assert.assertEquals(moduleA, doRequest("/a"));
            Assert.assertEquals(moduleB, doRequest("/b"));
        }
    }


    /*
     * The ServerAuthConfig, and with it the ServerAuthModule instances, is
     * created once per web application and then re-used, for requests that
     * are authenticated by the Authenticator and for calls to
     * HttpServletRequest.authenticate().
     */
    @Test
    public void testServerAuthConfigCreatedOncePerContextWithAuthenticate() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a", new TesterAuthenticateServlet());
        Context ctxB = addContext(tomcat, "/b", new TesterAuthenticateServlet());

        tomcat.start();

        SimpleAuthConfigProvider provider =
                new SimpleAuthConfigProvider(createProperties(TesterServerAuthModuleLogin.class), null);
        registerProvider(ctxA, provider);
        registerProvider(ctxB, provider);

        String moduleA = doRequest("/a");
        String moduleB = doRequest("/b");
        Assert.assertNotEquals("Web applications must not share a ServerAuthModule", moduleA, moduleB);
        for (int i = 0; i < 2; i++) {
            Assert.assertEquals(moduleA, doRequest("/a"));
            Assert.assertEquals(moduleB, doRequest("/b"));
        }

        Assert.assertEquals(2, INITIALISED_MODULES.size());
        Assert.assertTrue(INITIALISED_MODULES.contains(moduleA));
        Assert.assertTrue(INITIALISED_MODULES.contains(moduleB));
    }


    /*
     * HttpServletRequest.logout() must clean the Subject with the
     * ServerAuthConfig of the web application.
     */
    @Test
    public void testLogoutUsesServerAuthConfigOfContext() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a", new TesterServlet());
        Context ctxB = addContext(tomcat, "/b", new TesterLogoutServlet());

        tomcat.start();

        SimpleAuthConfigProvider provider =
                new SimpleAuthConfigProvider(createProperties(TesterServerAuthModuleLogin.class), null);
        registerProvider(ctxA, provider);
        registerProvider(ctxB, provider);

        String moduleA = doRequest("/a");
        String moduleB = doRequest("/b");

        Assert.assertNotEquals("Web applications must not share a ServerAuthModule", moduleA, moduleB);
        Assert.assertEquals(Collections.singletonList(moduleB), CLEANED_SUBJECT_MODULES);
    }


    /*
     * A change of the provider registration must be picked up by the
     * Authenticator even though it caches the ServerAuthConfig.
     */
    @Test
    public void testProviderRegistrationChange() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a");

        tomcat.start();

        registerProvider(ctxA, TesterServerAuthModuleId.class);

        Assert.assertNotNull(doRequest("/a"));

        // Replace the registration
        registerProvider(ctxA, TesterServerAuthModuleDeny.class);
        // The AuthConfigFactory implementation in this version does not notify
        // the registered listeners when a registration changes so notify the
        // Authenticator of the change directly.
        ((AuthenticatorBase) ctxA.getAuthenticator()).notify("HttpServlet", getAppContext(ctxA));

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/a/", bc, null);
        Assert.assertEquals(HttpServletResponse.SC_FORBIDDEN, rc);
        Assert.assertNotEquals("OK", bc.toString());
    }


    /*
     * If the provider cannot create a ServerAuthConfig the request fails with
     * a 500 response and the ServerAuthConfig is created again for the next
     * request.
     */
    @Test
    public void testServerAuthConfigFailureIsRetried() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxA = addContext(tomcat, "/a");

        registerProvider(ctxA,
                new TesterFailOnceAuthConfigProvider(createProperties(TesterServerAuthModuleId.class)));

        tomcat.start();

        ByteChunk bc = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/a/", bc, null);
        Assert.assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, rc);
        Assert.assertFalse(bc.toString(), bc.toString().contains("Exception"));

        Assert.assertNotNull(doRequest("/a"));
    }


    private static Context addContext(Tomcat tomcat, String contextPath) {
        return addContext(tomcat, contextPath, new TesterServlet());
    }


    private static Context addContext(Tomcat tomcat, String contextPath, HttpServlet servlet) {
        Context ctx = tomcat.addContext(contextPath, null);
        Tomcat.addServlet(ctx, "servlet", servlet);
        ctx.addServletMappingDecoded("/", "servlet");
        return ctx;
    }


    private String doRequest(String contextPath) throws IOException {
        ByteChunk bc = new ByteChunk();
        Map<String,List<String>> resHeaders = new HashMap<>();
        int rc = getUrl("http://localhost:" + getPort() + contextPath + "/", bc, resHeaders);
        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertEquals("OK", bc.toString());
        List<String> values = resHeaders.get(MODULE_ID_HEADER);
        Assert.assertNotNull(values);
        Assert.assertEquals(1, values.size());
        return values.get(0);
    }


    private int doUserRequest(String contextPath, String user) throws IOException {
        ByteChunk bc = new ByteChunk();
        Map<String,List<String>> reqHeaders = new HashMap<>();
        reqHeaders.put(USER_HEADER, Collections.singletonList(user));
        int rc = getUrl("http://localhost:" + getPort() + contextPath + "/", bc, reqHeaders, null);
        if (rc == HttpServletResponse.SC_OK) {
            Assert.assertEquals("OK", bc.toString());
        }
        return rc;
    }


    private static Map<String,String> createProperties(Class<? extends ServerAuthModule> moduleClass) {
        Map<String,String> properties = new HashMap<>();
        properties.put(MODULE_KEY, moduleClass.getName());
        return properties;
    }


    private static String getAppContext(Context ctx) {
        // The application context used by AuthenticatorBase
        ServletContext servletContext = ctx.getServletContext();
        return servletContext.getVirtualServerName() + " " + servletContext.getContextPath();
    }


    private void registerProvider(Context ctx, Class<? extends ServerAuthModule> moduleClass) {
        registerProvider(ctx, new SimpleAuthConfigProvider(createProperties(moduleClass), null));
    }


    private void registerProvider(Context ctx, AuthConfigProvider provider) {
        // The AuthConfigFactory implementation in this version only performs
        // exact matches on layer and application context so register the
        // provider for the application context used by AuthenticatorBase
        String registrationID = AuthConfigFactory.getFactory().registerConfigProvider(
                provider, "HttpServlet", getAppContext(ctx), "Test");
        if (!registrationIDs.contains(registrationID)) {
            registrationIDs.add(registrationID);
        }
    }


    /*
     * Fails to create a ServerAuthConfig the first time it is asked for one.
     */
    public static class TesterFailOnceAuthConfigProvider extends SimpleAuthConfigProvider {

        private final AtomicBoolean failed = new AtomicBoolean(false);

        public TesterFailOnceAuthConfigProvider(Map<String,String> properties) {
            super(properties, null);
        }

        @Override
        public ServerAuthConfig getServerAuthConfig(String layer, String appContext,
                CallbackHandler handler) throws AuthException {
            if (failed.compareAndSet(false, true)) {
                throw new AuthException();
            }
            return super.getServerAuthConfig(layer, appContext, handler);
        }
    }


    /*
     * Configures the ServerAuthModule of each web application with the single
     * user that is valid for that web application.
     */
    public static class TesterUserAuthConfigProvider extends SimpleAuthConfigProvider {

        private final Map<String,String> validUsers;

        public TesterUserAuthConfigProvider(Map<String,String> validUsers) {
            super(createProperties(TesterServerAuthModuleUser.class), null);
            this.validUsers = validUsers;
        }

        @Override
        protected ServerAuthConfig createServerAuthConfig(String layer, String appContext,
                CallbackHandler handler, Map<String,String> properties) {
            Map<String,String> appContextProperties = new HashMap<>(properties);
            appContextProperties.put(VALID_USER_OPTION, validUsers.get(appContext));
            return super.createServerAuthConfig(layer, appContext, handler, appContextProperties);
        }
    }


    /*
     * Allows every request and identifies the module instance that handled
     * it via a response header.
     */
    public static class TesterServerAuthModuleId extends TesterServerAuthModuleBase {

        private static final AtomicInteger COUNTER = new AtomicInteger();

        protected final String id = Integer.toString(COUNTER.incrementAndGet());

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            ((HttpServletResponse) messageInfo.getResponseMessage()).setHeader(MODULE_ID_HEADER, id);
            return AuthStatus.SUCCESS;
        }
    }


    /*
     * Authenticates every request as a user specific to the module instance
     * and records the module instances that are initialised and that clean a
     * Subject.
     */
    public static class TesterServerAuthModuleLogin extends TesterServerAuthModuleId {

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            super.initialize(requestPolicy, responsePolicy, handler, options);
            INITIALISED_MODULES.add(id);
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            AuthStatus result = super.validateRequest(messageInfo, clientSubject, serviceSubject);
            clientSubject.getPrivateCredentials().add(
                    new GenericPrincipal("user" + id, null, Collections.<String>emptyList()));
            return result;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            CLEANED_SUBJECT_MODULES.add(id);
        }
    }


    /*
     * Only allows the user configured for the module via its options.
     */
    public static class TesterServerAuthModuleUser extends TesterServerAuthModuleBase {

        private String validUser;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            super.initialize(requestPolicy, responsePolicy, handler, options);
            validUser = (String) options.get(VALID_USER_OPTION);
        }

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            HttpServletRequest request = (HttpServletRequest) messageInfo.getRequestMessage();
            String user = request.getHeader(USER_HEADER);
            if (user != null && user.equals(validUser)) {
                clientSubject.getPrivateCredentials().add(
                        new GenericPrincipal(user, null, Collections.<String>emptyList()));
                return AuthStatus.SUCCESS;
            }
            ((HttpServletResponse) messageInfo.getResponseMessage()).setStatus(HttpServletResponse.SC_FORBIDDEN);
            return AuthStatus.SEND_FAILURE;
        }
    }


    /*
     * Rejects every request.
     */
    public static class TesterServerAuthModuleDeny extends TesterServerAuthModuleBase {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            ((HttpServletResponse) messageInfo.getResponseMessage()).setStatus(HttpServletResponse.SC_FORBIDDEN);
            return AuthStatus.SEND_FAILURE;
        }
    }


    public abstract static class TesterServerAuthModuleBase implements ServerAuthModule {

        protected CallbackHandler handler;

        @Override
        public void initialize(MessagePolicy requestPolicy, MessagePolicy responsePolicy,
                CallbackHandler handler, @SuppressWarnings("rawtypes") Map options) throws AuthException {
            this.handler = handler;
        }

        @SuppressWarnings("rawtypes")
        @Override
        public Class[] getSupportedMessageTypes() {
            return new Class[] { HttpServletRequest.class, HttpServletResponse.class };
        }

        @Override
        public AuthStatus secureResponse(MessageInfo messageInfo, Subject serviceSubject) throws AuthException {
            return AuthStatus.SEND_SUCCESS;
        }

        @Override
        public void cleanSubject(MessageInfo messageInfo, Subject subject) throws AuthException {
            // NO-OP
        }
    }


    public static class TesterServerAuthModuleException extends TesterServerAuthModuleBase {

        @Override
        public AuthStatus validateRequest(MessageInfo messageInfo, Subject clientSubject, Subject serviceSubject)
                throws AuthException {
            // Fail without setting an HTTP status code
            throw new AuthException();
        }
    }


    /*
     * Authenticates the request (again) with HttpServletRequest.authenticate().
     */
    public static class TesterAuthenticateServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            if (req.authenticate(resp)) {
                resp.setContentType("text/plain");
                resp.getWriter().print("OK");
            }
        }
    }


    /*
     * Logs the authenticated user out with HttpServletRequest.logout().
     */
    public static class TesterLogoutServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            req.logout();
            resp.setContentType("text/plain");
            resp.getWriter().print("OK");
        }
    }
}
