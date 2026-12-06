/*
 * Copyright @ 2015 Atlassian Pty Ltd
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package net.java.otr4j.session;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 *
 * @author Danny van Heumen
 */
class InstanceTagTest {
    @Test
    void testConstructZeroTag() {
        InstanceTag tag = new InstanceTag(0);
        Assertions.assertEquals(0, tag.getValue());
    }

    @Test
    void testConstructSmallestTag() {
        InstanceTag tag = new InstanceTag(InstanceTag.SMALLEST_VALUE);
        Assertions.assertEquals(InstanceTag.SMALLEST_VALUE, tag.getValue());
    }

    @Test
    void testConstructTooSmallTagLowerBound() {
        assertThrows(IllegalArgumentException.class, () -> new InstanceTag(1));
    }

    @Test
    void testConstructTooSmallTagUpperBound() {
        assertThrows(IllegalArgumentException.class, () -> new InstanceTag(255));
    }

    @Test
    void testConstructLargestTag() {
        InstanceTag tag = new InstanceTag(InstanceTag.HIGHEST_VALUE);
        // Make sure that value gets preserved as is.
        Assertions.assertEquals(0xffffffff, InstanceTag.HIGHEST_VALUE & tag.getValue());
    }

    @Test
    void testConstructSomeOtherLargeValue() {
        InstanceTag tag = new InstanceTag(0xedcbafed);
        // Just testing another arbitrary value in signed int's negative area.
        Assertions.assertEquals(0xedcbafed, 0xedcbafed & tag.getValue());
    }

    /**
     * A quick check of the area in which the tag values are distributed.
     * This thing isn't fool proof, but should work in almost all cases.
     */
    @Test
    void testConstructorRandomness() {
        int[] distr = new int[1000];
        InstanceTag tag;
        int val;
        long longval;
        int idx;
        for (int i = 0; i < 500000; i++) {
            tag = new InstanceTag();
            val = tag.getValue();
            Assertions.assertFalse(0 <= val && val < InstanceTag.SMALLEST_VALUE, "" + val);
            // convert to long preserving bits (i.e. don't convert negative int to negative long
            longval = val & 0xffffffffL;
            idx = (int) ((double) (longval - 0x00000100L) / 0xfffffeffL * distr.length);
            distr[idx]++;
        }
        for (int part : distr) {
            Assertions.assertTrue(part > 0);
        }
    }
}
