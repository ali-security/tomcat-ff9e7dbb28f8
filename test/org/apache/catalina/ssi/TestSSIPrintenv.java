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
package org.apache.catalina.ssi;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

public class TestSSIPrintenv {

    private static final long LAST_MODIFIED = 60 * 60 * 24 * 1000;


    @Test
    public void testPrintenvEncodesOutput() throws Exception {
        TesterSSIExternalResolver resolver = new TesterSSIExternalResolver();
        // Simulates a request header (e.g. HTTP_USER_AGENT) or other variable
        // controlled by a client
        resolver.setVariableValue("XSS", "<script>alert('xss')</script>");

        SSIMediator mediator = new SSIMediator(resolver, LAST_MODIFIED);

        StringWriter sw = new StringWriter();
        PrintWriter writer = new PrintWriter(sw);

        SSIPrintenv printenv = new SSIPrintenv();
        printenv.process(mediator, "printenv", new String[0], new String[0], writer);
        writer.flush();

        String output = sw.toString();

        Assert.assertFalse(output, output.contains("<script>"));
        Assert.assertTrue(output,
                output.contains("XSS=&lt;script&gt;alert(&#39;xss&#39;)&lt;&#47;script&gt;"));
    }


    private static class TesterSSIExternalResolver
            implements SSIExternalResolver {

        private Map<String,String> variables = new HashMap<>();

        @Override
        public void addVariableNames(Collection<String> variableNames) {
            for (String name : variables.keySet()) {
                variableNames.add(name);
            }
        }

        @Override
        public String getVariableValue(String name) {
            return variables.get(name);
        }

        @Override
        public void setVariableValue(String name, String value) {
            variables.put(name, value);
        }

        @Override
        public Date getCurrentDate() {
            return null;
        }

        @Override
        public long getFileSize(String path, boolean virtual)
                throws IOException {
            return 0;
        }

        @Override
        public long getFileLastModified(String path, boolean virtual)
                throws IOException {
            return 0;
        }

        @Override
        public String getFileText(String path, boolean virtual)
                throws IOException {
            return null;
        }

        @Override
        public void log(String message, Throwable throwable) {
            // NO-OP
        }
    }
}
