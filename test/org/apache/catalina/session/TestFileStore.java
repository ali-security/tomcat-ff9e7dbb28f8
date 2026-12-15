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
package org.apache.catalina.session;

import java.io.File;
import java.io.IOException;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Session;
import org.apache.catalina.startup.LoggingBaseTest;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterServletContext;

/**
 * Tests that {@link FileStore} only reads, writes and deletes session files
 * located within the configured storage directory.
 */
public class TestFileStore extends LoggingBaseTest {

    private static final String SESSION_ID = "0123456789ABCDEF0123456789ABCDEF";

    private StandardManager manager;


    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();

        TesterContext context = new TesterContext();
        context.setServletContext(new TesterServletContext());
        manager = new StandardManager();
        manager.setContext(context);
    }


    @Test
    public void testSaveAndLoad() throws Exception {
        File storeDir = new File(getTemporaryDirectory(), "store");
        FileStore store = createStore(storeDir);

        saveSession(store, SESSION_ID);
        Assert.assertTrue(new File(storeDir, SESSION_ID + ".session").isFile());

        Session session = store.load(SESSION_ID);
        Assert.assertNotNull(session);
        Assert.assertEquals(SESSION_ID, session.getIdInternal());

        store.remove(SESSION_ID);
        Assert.assertFalse(new File(storeDir, SESSION_ID + ".session").exists());
    }


    /*
     * CVE-2020-9484: a session ID containing a path traversal must not be
     * able to load (deserialize) a file located outside the storage directory.
     */
    @Test
    public void testLoadPathTraversal() throws Exception {
        doTestLoadPathTraversal("evil");
    }


    /*
     * CVE-2021-25329: the storage directory check must not be bypassed by a
     * directory that shares the storage directory name as a prefix.
     */
    @Test
    public void testLoadPathTraversalSharedPrefix() throws Exception {
        doTestLoadPathTraversal("store-evil");
    }


    private void doTestLoadPathTraversal(String evilDirName) throws Exception {
        File evilDir = new File(getTemporaryDirectory(), evilDirName);
        File storeDir = new File(getTemporaryDirectory(), "store");

        // Attacker controlled session file outside of the storage directory
        saveSession(createStore(evilDir), SESSION_ID);
        File evilFile = new File(evilDir, SESSION_ID + ".session");
        Assert.assertTrue(evilFile.isFile());

        FileStore store = createStore(storeDir);
        // Ensure the storage directory exists
        Assert.assertEquals(0, store.getSize());

        Session session = store.load("../" + evilDirName + "/" + SESSION_ID);
        Assert.assertNull(session);
    }


    @Test
    public void testRemovePathTraversal() throws Exception {
        doTestRemovePathTraversal("evil");
    }


    @Test
    public void testRemovePathTraversalSharedPrefix() throws Exception {
        doTestRemovePathTraversal("store-evil");
    }


    private void doTestRemovePathTraversal(String evilDirName) throws Exception {
        File evilDir = new File(getTemporaryDirectory(), evilDirName);
        File storeDir = new File(getTemporaryDirectory(), "store");

        saveSession(createStore(evilDir), SESSION_ID);
        File evilFile = new File(evilDir, SESSION_ID + ".session");
        Assert.assertTrue(evilFile.isFile());

        FileStore store = createStore(storeDir);
        store.remove("../" + evilDirName + "/" + SESSION_ID);

        Assert.assertTrue(evilFile.isFile());
    }


    @Test
    public void testSavePathTraversal() throws Exception {
        doTestSavePathTraversal("evil");
    }


    @Test
    public void testSavePathTraversalSharedPrefix() throws Exception {
        doTestSavePathTraversal("store-evil");
    }


    private void doTestSavePathTraversal(String evilDirName) throws Exception {
        File evilDir = new File(getTemporaryDirectory(), evilDirName);
        Assert.assertTrue(evilDir.mkdirs());
        File storeDir = new File(getTemporaryDirectory(), "store");

        FileStore store = createStore(storeDir);
        saveSession(store, "../" + evilDirName + "/" + SESSION_ID);

        Assert.assertFalse(new File(evilDir, SESSION_ID + ".session").exists());
    }


    private FileStore createStore(File directory) {
        FileStore store = new FileStore();
        store.setManager(manager);
        store.setDirectory(directory.getAbsolutePath());
        return store;
    }


    private void saveSession(FileStore store, String id) throws IOException {
        StandardSession session = new StandardSession(manager);
        session.setValid(true);
        session.setCreationTime(System.currentTimeMillis());
        session.setMaxInactiveInterval(60);
        session.setId(id, false);
        store.save(session);
    }
}
