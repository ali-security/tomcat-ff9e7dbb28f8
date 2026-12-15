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

import java.io.IOException;
import java.net.SocketTimeoutException;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.connector.Connector;

public class TestHttp2Timeouts extends Http2TestBase {

    @Override
    @Before
    public void http2Connect() throws Exception {
        super.http2Connect();
    }


    /*
     * Simple request won't fill buffer so timeout will occur in Tomcat internal
     * code during response completion.
     */
    @Test
    public void testClientWithEmptyWindow() throws Exception {
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 0));
        sendSimpleGetRequest(3);

        // Settings
        parser.readFrame(false);
        // Headers
        parser.readFrame(false);

        output.clearTrace();

        parser.readFrame(false);
        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * Large request will fill buffer so timeout will occur in application code
     * during response write (when Tomcat commits the response and flushes the
     * buffer as a result of the buffer filling).
     */
    @Test
    public void testClientWithEmptyWindowLargeResponse() throws Exception {
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 0));
        sendLargeGetRequest(3);

        // Settings
        parser.readFrame(false);
        // Headers
        parser.readFrame(false);

        output.clearTrace();

        parser.readFrame(false);
        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * Large response with a stream window that is large enough for the whole
     * response but the client never increases the connection window. Once the
     * connection window has been exhausted the write must time out and the
     * connection must be closed rather than the server thread blocking
     * indefinitely waiting for a connection level WINDOW_UPDATE that never
     * arrives (CVE-2019-10072).
     */
    @Test
    public void testClientWithEmptyConnectionWindowLargeResponse() throws Exception {
        // Use a new connection with a read timeout that is longer than the
        // client's socket timeout so only the write timeout can close the
        // connection.
        Connector connector = getTomcatInstance().getConnector();
        Http2Protocol http2Protocol = (Http2Protocol) connector.findUpgradeProtocols()[0];
        http2Protocol.setReadTimeout(60000);
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        // Make sure the stream window is not the limiting factor
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 1024 * 1024));
        sendLargeGetRequest(3);

        output.clearTrace();

        // Never send a WINDOW_UPDATE for the connection. Read everything the
        // server is prepared to send. The server must close the connection
        // once the write timeout expires.
        try {
            while (true) {
                parser.readFrame(true);
            }
        } catch (SocketTimeoutException ste) {
            Assert.fail("The connection was not closed");
        } catch (IOException ioe) {
            // Expected. The server closed the connection.
        }

        String trace = output.getTrace();
        // Part of the response was written before the connection window was
        // exhausted but the response was never completed
        Assert.assertTrue(trace, trace.contains("3-HeadersStart"));
        Assert.assertTrue(trace, trace.contains("3-Body-"));
        Assert.assertFalse(trace, trace.contains("3-EndOfStream"));
    }


    /*
     * Timeout with app reading request body directly.
     */
    @Test
    public void testClientPostsNoBody() throws Exception {
        sendSimplePostRequest(3,  null,  false);

        // Headers
        parser.readFrame(false);
        output.clearTrace();

        parser.readFrame(false);

        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * Timeout with app processing parameters.
     */
    @Test
    public void testClientPostsNoParameters() throws Exception {
        sendParameterPostRequest(3, null, null, 10, false);

        // Headers
        parser.readFrame(false);
        output.clearTrace();

        parser.readFrame(false);

        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }
}
