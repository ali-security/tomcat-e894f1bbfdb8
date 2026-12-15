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
package org.apache.tomcat.util.security;

import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Test cases for {@link ConstantTime}.
 */
public class TestConstantTime {

    private static final String SECRET = "RIGHTSECRET";


    private static ByteChunk toByteChunk(String s) {
        byte[] bytes = s.getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(bytes, 0, bytes.length);
        return bc;
    }


    @Test
    public void testStringEqual() {
        Assert.assertTrue(ConstantTime.equals(SECRET, SECRET, false));
        Assert.assertTrue(ConstantTime.equals(SECRET, new String(SECRET), false));
        Assert.assertTrue(ConstantTime.equals("", "", false));
    }


    @Test
    public void testStringNotEqual() {
        // Mismatch in the first character
        Assert.assertFalse(ConstantTime.equals(SECRET, "XIGHTSECRET", false));
        // Mismatch in the last character
        Assert.assertFalse(ConstantTime.equals(SECRET, "RIGHTSECREX", false));
        Assert.assertFalse(ConstantTime.equals(SECRET, "WRONGSECRET", false));
    }


    @Test
    public void testStringDifferentLength() {
        Assert.assertFalse(ConstantTime.equals(SECRET, SECRET + "X", false));
        Assert.assertFalse(ConstantTime.equals(SECRET + "X", SECRET, false));
        Assert.assertFalse(ConstantTime.equals(SECRET, "RIGHT", false));
        Assert.assertFalse(ConstantTime.equals("RIGHT", SECRET, false));
        Assert.assertFalse(ConstantTime.equals(SECRET, "", false));
        Assert.assertFalse(ConstantTime.equals("", SECRET, false));
        // Longer string that repeats the first character of the shorter one
        Assert.assertFalse(ConstantTime.equals("s", "ss", false));
        Assert.assertFalse(ConstantTime.equals("ss", "s", false));
    }


    @Test
    public void testStringNull() {
        Assert.assertTrue(ConstantTime.equals((String) null, (String) null, false));
        Assert.assertFalse(ConstantTime.equals(null, SECRET, false));
        Assert.assertFalse(ConstantTime.equals(SECRET, null, false));
        Assert.assertFalse(ConstantTime.equals(null, "", true));
        Assert.assertFalse(ConstantTime.equals("", null, true));
    }


    @Test
    public void testStringIgnoreCase() {
        Assert.assertTrue(ConstantTime.equals("RightSecret", "rIGHTsECRET", true));
        Assert.assertFalse(ConstantTime.equals("RightSecret", "rIGHTsECRET", false));
        Assert.assertFalse(ConstantTime.equals("RightSecret", "rIGHTsECREX", true));
        Assert.assertFalse(ConstantTime.equals("RightSecret", "rIGHTsECRETX", true));
    }


    @Test
    public void testByteChunkEqual() {
        Assert.assertTrue(ConstantTime.equals(toByteChunk(SECRET), SECRET));
        Assert.assertTrue(ConstantTime.equals(toByteChunk(""), ""));
    }


    @Test
    public void testByteChunkNotEqual() {
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET), "WRONGSECRET"));
        // Mismatch in the first character
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET), "XIGHTSECRET"));
        // Mismatch in the last character
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET), "RIGHTSECREX"));
        // Comparison is case sensitive
        Assert.assertFalse(ConstantTime.equals(toByteChunk("rightsecret"), SECRET));
    }


    @Test
    public void testByteChunkDifferentLength() {
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET), SECRET + "X"));
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET + "X"), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("RIGHT"), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET), "RIGHT"));
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET), ""));
        Assert.assertFalse(ConstantTime.equals(toByteChunk(""), SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("ss"), "s"));
        Assert.assertFalse(ConstantTime.equals(toByteChunk("s"), "ss"));
    }


    @Test
    public void testByteChunkOffset() {
        // Only the bytes inside the chunk (start to end) must take part in the comparison
        byte[] bytes = ("xx" + SECRET + "yy").getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(bytes, 2, SECRET.length());

        Assert.assertTrue(ConstantTime.equals(bc, SECRET));
        Assert.assertFalse(ConstantTime.equals(bc, "xx" + SECRET + "yy"));
        Assert.assertFalse(ConstantTime.equals(bc, "xx" + SECRET));
        Assert.assertFalse(ConstantTime.equals(bc, SECRET + "yy"));
    }


    @Test
    public void testByteChunkNull() {
        Assert.assertTrue(ConstantTime.equals((ByteChunk) null, (String) null));
        Assert.assertFalse(ConstantTime.equals((ByteChunk) null, SECRET));
        Assert.assertFalse(ConstantTime.equals(toByteChunk(SECRET), (String) null));
    }


    @Test
    public void testByteArrayEqual() {
        Assert.assertTrue(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 3 }));
        Assert.assertTrue(ConstantTime.equals(new byte[0], new byte[0]));
    }


    @Test
    public void testByteArrayNotEqual() {
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 0, 2, 3 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 4 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2 }, new byte[] { 1, 2, 3 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1 }, new byte[0]));
    }


    @Test
    public void testByteArrayNull() {
        Assert.assertTrue(ConstantTime.equals((byte[]) null, (byte[]) null));
        Assert.assertFalse(ConstantTime.equals((byte[]) null, new byte[] { 1 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1 }, (byte[]) null));
    }
}
