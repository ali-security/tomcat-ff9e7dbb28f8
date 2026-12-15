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
import org.junit.Test;

/*
 * CVE-2019-0199. A client that floods the connection with overhead frames
 * (SETTINGS, PING, PRIORITY) without making any requests must have the
 * connection closed.
 */
public class TestHttp2Overhead extends Http2TestBase {

    private static final int FLOOD_FRAME_COUNT = 100;


    @Test
    public void testSettingsFlood() throws Exception {
        http2Connect();

        try {
            for (int i = 0; i < FLOOD_FRAME_COUNT; i++) {
                sendSettings(0, false, new SettingValue(Setting.MAX_HEADER_LIST_SIZE.getId(), 16 * 1024));
            }
        } catch (IOException ioe) {
            // The server may close the connection while the client is still
            // sending frames
        }

        doTestConnectionClosed();
    }


    @Test
    public void testPingFlood() throws Exception {
        http2Connect();

        try {
            for (int i = 0; i < FLOOD_FRAME_COUNT; i++) {
                sendPing(0, false, new byte[8]);
            }
        } catch (IOException ioe) {
            // The server may close the connection while the client is still
            // sending frames
        }

        doTestConnectionClosed();
    }


    @Test
    public void testPriorityFlood() throws Exception {
        http2Connect();

        try {
            for (int i = 0; i < FLOOD_FRAME_COUNT; i++) {
                sendPriority(3 + i * 2, 0, 15);
            }
        } catch (IOException ioe) {
            // The server may close the connection while the client is still
            // sending frames
        }

        doTestConnectionClosed();
    }


    private void doTestConnectionClosed() throws Exception {
        try {
            String trace;
            do {
                parser.readFrame(true);
                trace = output.getTrace();
            } while (!trace.contains("0-Goaway-"));
            Assert.assertTrue(trace,
                    trace.contains("]-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]-["));
        } catch (SocketTimeoutException ste) {
            Assert.fail("The connection was not closed");
        } catch (IOException ioe) {
            // On some platform / Connector combinations the TCP connection
            // close will be processed before the client gets a chance to read
            // the connection close frame.
        }
    }
}
