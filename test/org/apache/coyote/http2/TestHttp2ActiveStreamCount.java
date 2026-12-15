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

import java.nio.ByteBuffer;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Connector;
import org.apache.coyote.Adapter;
import org.apache.coyote.Request;
import org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler;
import org.apache.tomcat.util.http.MimeHeaders;

/**
 * Tests for the counting of active (remote) HTTP/2 streams (CVE-2024-34750).
 * <p>
 * A stream must be added to, and removed from, the count of active streams no
 * more than once and must be removed once it is no longer active. The count of
 * active streams is used to enforce the maximum number of concurrent streams.
 * If the count is not maintained correctly it never returns to zero and, once
 * enough streams have been mis-counted, every new stream on the connection is
 * refused.
 */
public class TestHttp2ActiveStreamCount extends Http2TestBase {

    private static final AtomicReference<Http2UpgradeHandler> HANDLER = new AtomicReference<>();

    private long maxConcurrentStreams;


    /*
     * A stream that is reset by the client while it is still active is removed
     * from the active stream count by the reset. When the response for that
     * stream subsequently completes, the end of stream processing attempts to
     * remove the same stream from the active stream count a second time. That
     * second removal must be a NO-OP.
     */
    @Test
    public void testStreamRemovedFromActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        // Client sends HEADERS with the end of stream flag set
        stream.receivedStartOfHeaders(false);
        stream.incrementActiveRemoteStreamCount();
        Assert.assertEquals(1, handler.activeRemoteStreamCount.get());
        stream.receivedEndOfStream();
        // Stream is half closed (remote) so it is still active
        Assert.assertTrue(stream.isActive());

        // Client resets the stream while the response is still being written.
        // This mirrors what Http2UpgradeHandler.reset() does for a stream that
        // is still active when the RST_STREAM frame is received.
        stream.receiveReset(Http2Error.CANCEL.getCode());
        Assert.assertFalse(stream.isActive());
        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());

        // The response then completes. This must not remove the stream from
        // the active stream count a second time leaving the count negative.
        handler.sentEndOfStream(stream);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());

        // Any further attempts must also be NO-OPs
        handler.decrementActiveRemoteStreamCount(stream);
        handler.sentEndOfStream(stream);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A response that completes normally must remove the stream from the count
     * of active streams exactly once.
     */
    @Test
    public void testSentEndOfStreamRemovesStreamFromActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        stream.receivedStartOfHeaders(false);
        stream.incrementActiveRemoteStreamCount();
        stream.receivedEndOfStream();
        Assert.assertEquals(1, handler.activeRemoteStreamCount.get());
        Assert.assertTrue(stream.isActive());

        handler.sentEndOfStream(stream);
        Assert.assertFalse(stream.isActive());
        Assert.assertEquals("Stream not removed from the active stream count once complete",
                0, handler.activeRemoteStreamCount.get());

        handler.sentEndOfStream(stream);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream that was never added to the active stream count (e.g. a stream
     * created by a PRIORITY frame that never receives a HEADERS frame) must
     * never be removed from it.
     */
    @Test
    public void testStreamNotRemovedFromActiveCountIfNeverAdded() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals("Stream removed from the active stream count without being added",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * A stream must only be added to the active stream count once no matter how
     * many HEADERS frames (e.g. request headers followed by trailer fields) it
     * receives.
     */
    @Test
    public void testStreamAddedToActiveCountOnceOnly() throws Exception {
        Http2UpgradeHandler handler = new Http2UpgradeHandler(new Http2Protocol(), null, null);
        Stream stream = new Stream(Integer.valueOf(3), handler);

        stream.incrementActiveRemoteStreamCount();
        stream.incrementActiveRemoteStreamCount();
        stream.incrementActiveRemoteStreamCount();
        Assert.assertEquals("Stream added to the active stream count more than once",
                1, handler.activeRemoteStreamCount.get());

        handler.decrementActiveRemoteStreamCount(stream);
        Assert.assertEquals(0, handler.activeRemoteStreamCount.get());
    }


    /*
     * End to end test. A stream that is reset by the server because the request
     * headers exceed the configured limits must be removed from the count of
     * active streams. Note that the stream is added to that count as soon as
     * the HEADERS frame starts to be processed - before the point at which the
     * limits are found to have been exceeded.
     */
    @Test
    public void testStreamResetByServerReturnsActiveStreamCountToZero() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(200);
        // Ensure the request below exceeds the header count limit
        http2Protocol.setMaxHeaderCount(10);
        Http2UpgradeHandler handler = startAndConnect();

        // Too many headers. The server resets the stream.
        sendGetRequestWithCustomHeaders(3, 20, 32);

        parser.readFrame(true);
        Assert.assertEquals("3-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]\n",
                output.getTrace());
        output.clearTrace();

        awaitActiveStreamCount(handler, 0);

        // The connection must still be usable
        sendSimpleGetRequest(5);
        readSimpleGetResponse();
        Assert.assertEquals(getSimpleResponseTrace(5), output.getTrace());
        output.clearTrace();

        awaitActiveStreamCount(handler, 0);
    }


    /*
     * End to end test of the consequence of mis-counting active streams. Each
     * stream that is reset by the server because the request headers exceed
     * the configured limits must be removed from the count of active streams.
     * If it is not, a client can use a handful of such requests to exhaust the
     * maximum number of concurrent streams after which every new stream on the
     * connection is refused.
     */
    @Test
    public void testExcessiveHeadersDoNotExhaustMaxConcurrentStreams() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(2);
        http2Protocol.setMaxHeaderCount(10);
        Http2UpgradeHandler handler = startAndConnect();

        // Too many headers. The server resets each stream.
        for (int streamId = 3; streamId <= 5; streamId += 2) {
            sendGetRequestWithCustomHeaders(streamId, 20, 32);
            parser.readFrame(true);
            Assert.assertEquals(streamId + "-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]\n",
                    output.getTrace());
            output.clearTrace();
        }

        awaitActiveStreamCount(handler, 0);

        // The maximum number of concurrent streams must not have been consumed
        // by the reset streams so a new request must be processed rather than
        // refused.
        sendSimpleGetRequest(7);
        readSimpleGetResponse();
        Assert.assertEquals(getSimpleResponseTrace(7), output.getTrace());
        output.clearTrace();

        awaitActiveStreamCount(handler, 0);
    }


    /*
     * End to end test. A stream that is reset by the client while the response
     * is still being written is removed from the count of active streams by the
     * reset. The subsequent completion of the (aborted) response must not
     * remove the same stream from that count a second time.
     */
    @Test
    public void testClientResetWhileActiveReturnsActiveStreamCountToZero() throws Exception {
        enableTesterHttp2(200);
        Http2UpgradeHandler handler = startAndConnect();

        // A response that is larger than the stream flow control window so the
        // server is still writing it when the reset arrives.
        sendLargeGetRequest(3);
        // Read the response headers. The stream is now active on the server.
        parser.readFrame(true);
        output.clearTrace();
        awaitActiveStreamCount(handler, 1);

        sendRst(3, Http2Error.CANCEL.getCode());

        // The reset removes the stream from the count of active streams
        awaitActiveStreamCount(handler, 0);

        // Allow the server to finish processing the reset stream. The count
        // must remain at zero rather than dropping below it.
        Thread.sleep(1000);
        Assert.assertEquals("Stream removed from the active stream count more than once",
                0, handler.activeRemoteStreamCount.get());
    }


    /*
     * End to end test. Request trailer fields are sent in a second HEADERS
     * frame on an existing stream. That second HEADERS frame must not add the
     * stream to the count of active streams a second time.
     */
    @Test
    public void testRequestTrailersReturnActiveStreamCountToZero() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(200);
        http2Protocol.setAllowedTrailerHeaders(TRAILER_HEADER_NAME);
        Http2UpgradeHandler handler = startAndConnect();

        sendPostRequestWithTrailers(3);

        readFramesUntil("3-EndOfStream\n");

        awaitActiveStreamCount(handler, 0);
    }


    /*
     * End to end test. A request with trailer fields that exceed the configured
     * limits is reset by the server. The stream must be counted once (not once
     * per HEADERS frame) and must be removed from the count by the reset.
     */
    @Test
    public void testExcessiveRequestTrailersReturnActiveStreamCountToZero() throws Exception {
        Http2Protocol http2Protocol = enableTesterHttp2(200);
        http2Protocol.setAllowedTrailerHeaders(TRAILER_HEADER_NAME);
        http2Protocol.setMaxTrailerCount(0);
        Http2UpgradeHandler handler = startAndConnect();

        sendPostRequestWithTrailers(3);

        readFramesUntil("3-RST-[" + Http2Error.ENHANCE_YOUR_CALM.getCode() + "]\n");

        awaitActiveStreamCount(handler, 0);
    }


    private Http2UpgradeHandler startAndConnect() throws Exception {
        HANDLER.set(null);

        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();

        // validateHttp2InitialResponse() - modified to allow for the configured
        // maximum number of concurrent streams
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);
        parser.readFrame(true);

        Assert.assertEquals("0-Settings-[3]-[" + maxConcurrentStreams + "]\n" +
                "0-Settings-End\n" +
                "0-Settings-Ack\n" +
                "0-Ping-[0,0,0,0,0,0,0,1]\n" +
                getSimpleResponseTrace(1)
                , output.getTrace());
        output.clearTrace();

        Http2UpgradeHandler handler = HANDLER.get();
        Assert.assertNotNull("Failed to obtain the connection's upgrade handler", handler);
        awaitActiveStreamCount(handler, 0);
        return handler;
    }


    private void sendPostRequestWithTrailers(int streamId) throws Exception {
        byte[] headersFrameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataPayload = ByteBuffer.allocate(256);
        byte[] trailerFrameHeader = new byte[9];
        ByteBuffer trailerPayload = ByteBuffer.allocate(256);

        buildPostRequest(headersFrameHeader, headersPayload, false, dataFrameHeader, dataPayload,
                null, trailerFrameHeader, trailerPayload, streamId);

        writeFrame(headersFrameHeader, headersPayload);
        writeFrame(dataFrameHeader, dataPayload);
        writeFrame(trailerFrameHeader, trailerPayload);
    }


    /*
     * Read frames until the expected frame is seen. The number of frames read
     * is bounded so a missing frame triggers a test failure rather than a
     * hang.
     */
    private void readFramesUntil(String expected) throws Exception {
        for (int i = 0; i < 20 && !output.getTrace().contains(expected); i++) {
            parser.readFrame(true);
        }
        Assert.assertTrue(output.getTrace(), output.getTrace().contains(expected));
        output.clearTrace();
    }


    /*
     * The count of active streams is updated by the thread processing the
     * stream which is not the thread running this test so allow a little time
     * for the expected value to be reached.
     */
    private static void awaitActiveStreamCount(Http2UpgradeHandler handler, int expected)
            throws InterruptedException {
        int count = handler.activeRemoteStreamCount.get();
        long endTime = System.currentTimeMillis() + 10000;
        while (count != expected && System.currentTimeMillis() < endTime) {
            Thread.sleep(20);
            count = handler.activeRemoteStreamCount.get();
        }
        Assert.assertEquals("Unexpected count of active streams", expected, count);
    }


    private void sendGetRequestWithCustomHeaders(int streamId, int headerCount, int headerSize)
            throws Exception {
        StringBuilder headerValue = new StringBuilder(headerSize);
        for (int i = 0; i < headerSize; i++) {
            headerValue.append('a');
        }
        String v = headerValue.toString();

        MimeHeaders headers = new MimeHeaders();
        headers.addValue(":method").setString("GET");
        headers.addValue(":scheme").setString("http");
        headers.addValue(":path").setString("/simple");
        headers.addValue(":authority").setString("localhost:" + getPort());
        for (int i = 0; i < headerCount; i++) {
            headers.addValue("x-tomcattest" + i).setString(v);
        }

        ByteBuffer headersPayload = ByteBuffer.allocate(8 * 1024);
        HpackEncoder.State state = hpackEncoder.encode(headers, headersPayload);
        Assert.assertEquals(HpackEncoder.State.COMPLETE, state);
        headersPayload.flip();

        byte[] frameHeader = new byte[9];
        ByteUtil.setThreeBytes(frameHeader, 0, headersPayload.limit());
        frameHeader[3] = FrameType.HEADERS.getIdByte();
        // Flags. end of headers (0x04) and end of stream (0x01)
        frameHeader[4] = 0x05;
        ByteUtil.set31Bits(frameHeader, 5, streamId);

        writeFrame(frameHeader, headersPayload);
    }


    /*
     * As per Http2TestBase.enableHttp2() but using an upgrade protocol that
     * exposes the Http2UpgradeHandler created for the connection.
     */
    private Http2Protocol enableTesterHttp2(long maxConcurrentStreams) {
        Connector connector = getTomcatInstance().getConnector();
        Http2Protocol http2Protocol = new TesterHttp2Protocol();
        http2Protocol.setReadTimeout(10000);
        http2Protocol.setKeepAliveTimeout(25000);
        http2Protocol.setWriteTimeout(10000);
        http2Protocol.setMaxConcurrentStreams(maxConcurrentStreams);
        connector.addUpgradeProtocol(http2Protocol);
        this.maxConcurrentStreams = maxConcurrentStreams;
        return http2Protocol;
    }


    private static class TesterHttp2Protocol extends Http2Protocol {

        @Override
        public InternalHttpUpgradeHandler getInternalUpgradeHandler(Adapter adapter,
                Request coyoteRequest) {
            InternalHttpUpgradeHandler result =
                    super.getInternalUpgradeHandler(adapter, coyoteRequest);
            HANDLER.set((Http2UpgradeHandler) result);
            return result;
        }
    }
}
