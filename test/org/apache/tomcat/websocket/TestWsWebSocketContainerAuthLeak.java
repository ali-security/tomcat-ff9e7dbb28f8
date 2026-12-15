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
package org.apache.tomcat.websocket;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.websocket.ClientEndpointConfig;
import javax.websocket.ContainerProvider;
import javax.websocket.Session;
import javax.websocket.WebSocketContainer;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.authenticator.AuthenticatorBase;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.servlets.DefaultServlet;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.valves.ValveBase;
import org.apache.tomcat.util.buf.HexUtils;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;
import org.apache.tomcat.websocket.TesterMessageCountClient.TesterProgrammaticEndpoint;

/**
 * Tests that the WebSocket client does not keep the Authorization header value it generates in the user properties
 * of the client endpoint configuration once it is no longer required. A retained value would otherwise be sent to a
 * redirect target or to a different end point.
 */
public class TestWsWebSocketContainerAuthLeak extends WebSocketBaseTest {

    private static final String USER = "Aladdin";
    private static final String PWD = "open sesame";
    private static final String ROLE = "role";

    private static final String CONTEXT_PROTECTED = "/protected";
    private static final String CONTEXT_TARGET = "/target";


    @Test
    public void testAuthorizationNotRetainedAfterUpgrade() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        Context ctxProtected = tomcat.addContext(CONTEXT_PROTECTED, null);
        ctxProtected.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(ctxProtected, "default", new DefaultServlet());
        ctxProtected.addServletMappingDecoded("/", "default");
        addBasicAuthentication(tomcat, ctxProtected);

        AuthorizationCaptureValve targetValve = addTargetContext(tomcat);

        tomcat.start();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_USER_NAME, USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PASSWORD, PWD);

        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();

        // Authenticated connection to the protected end point
        Session wsSession = connect(wsContainer, clientEndpointConfig, CONTEXT_PROTECTED + "/");
        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();

        // The generated credentials must not be retained once the upgrade has succeeded
        Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));

        // Re-using the configuration for a different end point must not send the credentials
        wsSession = connect(wsContainer, clientEndpointConfig, CONTEXT_TARGET + "/");
        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();

        List<String> targetAuthorizationHeaders = targetValve.getAuthorizationHeaders();
        Assert.assertEquals(1, targetAuthorizationHeaders.size());
        Assert.assertNull(targetAuthorizationHeaders.get(0));

        // Re-using the configuration for the protected end point must still work (new authentication)
        wsSession = connect(wsContainer, clientEndpointConfig, CONTEXT_PROTECTED + "/");
        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();
        Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));
    }


    @Test
    public void testAuthorizationNotSentToRedirectTarget() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        // Protected context that redirects authenticated requests to the target context
        Context ctxProtected = tomcat.addContext(CONTEXT_PROTECTED, null);
        RedirectServlet redirectServlet = new RedirectServlet(CONTEXT_TARGET + "/");
        Tomcat.addServlet(ctxProtected, "redirect", redirectServlet);
        ctxProtected.addServletMappingDecoded("/", "redirect");
        addBasicAuthentication(tomcat, ctxProtected);

        AuthorizationCaptureValve targetValve = addTargetContext(tomcat);

        tomcat.start();

        ClientEndpointConfig clientEndpointConfig = createClientEndpointConfig();
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_USER_NAME, USER);
        clientEndpointConfig.getUserProperties().put(Constants.WS_AUTHENTICATION_PASSWORD, PWD);

        WebSocketContainer wsContainer = ContainerProvider.getWebSocketContainer();

        Session wsSession = connect(wsContainer, clientEndpointConfig, CONTEXT_PROTECTED + "/");
        Assert.assertTrue(wsSession.isOpen());
        wsSession.close();

        // The redirect was issued in response to an authenticated request
        List<String> redirectAuthorizationHeaders = redirectServlet.getAuthorizationHeaders();
        Assert.assertEquals(1, redirectAuthorizationHeaders.size());
        Assert.assertNotNull(redirectAuthorizationHeaders.get(0));

        // The credentials must not have been forwarded to the redirect target
        List<String> targetAuthorizationHeaders = targetValve.getAuthorizationHeaders();
        Assert.assertEquals(1, targetAuthorizationHeaders.size());
        Assert.assertNull(targetAuthorizationHeaders.get(0));
        Assert.assertNull(clientEndpointConfig.getUserProperties().get(Constants.AUTHORIZATION_HEADER_NAME));
    }


    @Test
    public void testDigestAuthorizationNoOpaque() throws Exception {
        String realm = "realm";
        String nonce = "dcd98b7102dd2f0e8b11d0f600bfb0c093";
        String authenticateHeader = "Digest realm=\"" + realm + "\", nonce=\"" + nonce + "\", qop=\"auth\"";

        Map<String,Object> userProperties = new HashMap<>();
        userProperties.put(Constants.WS_AUTHENTICATION_USER_NAME, USER);
        userProperties.put(Constants.WS_AUTHENTICATION_PASSWORD, PWD);

        DigestAuthenticator authenticator = new DigestAuthenticator();
        String authorization = authenticator.getAuthorization("/path", authenticateHeader, userProperties);
        doTestDigestResponse(authenticator, "GET", "/path", USER, PWD, realm, nonce, authorization);
        // No opaque in the challenge so none in the response
        Assert.assertFalse(authorization, authorization.contains("opaque"));
    }


    private void doTestDigestResponse(Authenticator authenticator, String method, String uri, String userName,
            String password, String realm, String nonce, String authorization) throws Exception {
        Map<String,String> parameters = authenticator.parseWWWAuthenticateHeader(authorization);

        String ha1 = md5(userName + ":" + realm + ":" + password);
        String ha2 = md5(method + ":" + uri);
        String expected = md5(ha1 + ":" + nonce + ":" + parameters.get("nc") + ":" + parameters.get("cnonce") + ":" +
                parameters.get("qop") + ":" + ha2);

        Assert.assertEquals(uri, parameters.get("uri"));
        Assert.assertEquals(expected, parameters.get("response"));
    }


    private static String md5(String value) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return HexUtils.toHexString(md.digest(value.getBytes(StandardCharsets.ISO_8859_1)));
    }


    private Session connect(WebSocketContainer wsContainer, ClientEndpointConfig clientEndpointConfig, String path)
            throws Exception {
        return wsContainer.connectToServer(TesterProgrammaticEndpoint.class, clientEndpointConfig,
                new URI("ws://localhost:" + getPort() + path));
    }


    private static ClientEndpointConfig createClientEndpointConfig() {
        ClientEndpointConfig clientEndpointConfig = ClientEndpointConfig.Builder.create().build();
        // Increase default timeout from 5s to 10s to try and reduce errors on
        // CI systems.
        clientEndpointConfig.getUserProperties().put(Constants.IO_TIMEOUT_MS_PROPERTY, "10000");
        return clientEndpointConfig;
    }


    private static void addBasicAuthentication(Tomcat tomcat, Context ctx) {
        SecurityCollection collection = new SecurityCollection();
        collection.addPatternDecoded("/*");

        tomcat.addUser(USER, PWD);
        tomcat.addRole(USER, ROLE);

        SecurityConstraint sc = new SecurityConstraint();
        sc.addAuthRole(ROLE);
        sc.addCollection(collection);
        ctx.addConstraint(sc);

        LoginConfig lc = new LoginConfig();
        lc.setAuthMethod("BASIC");
        ctx.setLoginConfig(lc);

        AuthenticatorBase basicAuthenticator = new org.apache.catalina.authenticator.BasicAuthenticator();
        ctx.getPipeline().addValve(basicAuthenticator);
    }


    private static AuthorizationCaptureValve addTargetContext(Tomcat tomcat) {
        // Unprotected context that records any Authorization header it receives
        Context ctxTarget = tomcat.addContext(CONTEXT_TARGET, null);
        ctxTarget.addApplicationListener(TesterEchoServer.Config.class.getName());
        Tomcat.addServlet(ctxTarget, "default", new DefaultServlet());
        ctxTarget.addServletMappingDecoded("/", "default");

        AuthorizationCaptureValve valve = new AuthorizationCaptureValve();
        ctxTarget.getPipeline().addValve(valve);
        return valve;
    }


    private static class AuthorizationCaptureValve extends ValveBase {

        private final List<String> authorizationHeaders = Collections.synchronizedList(new ArrayList<String>());

        AuthorizationCaptureValve() {
            super(true);
        }

        @Override
        public void invoke(Request request, Response response) throws IOException, ServletException {
            authorizationHeaders.add(request.getHeader(Constants.AUTHORIZATION_HEADER_NAME));
            getNext().invoke(request, response);
        }

        List<String> getAuthorizationHeaders() {
            return authorizationHeaders;
        }
    }


    private static class RedirectServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        private final String location;
        private final List<String> authorizationHeaders = Collections.synchronizedList(new ArrayList<String>());

        RedirectServlet(String location) {
            this.location = location;
        }

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
            authorizationHeaders.add(req.getHeader(Constants.AUTHORIZATION_HEADER_NAME));
            resp.sendRedirect(location);
        }

        List<String> getAuthorizationHeaders() {
            return authorizationHeaders;
        }
    }
}
