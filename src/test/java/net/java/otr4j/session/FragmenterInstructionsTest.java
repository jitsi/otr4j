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


import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Fragmenter Instructions tests.
 *
 * @author Danny van Heumen
 */
public class FragmenterInstructionsTest {
	@Test
	void testConstruction() {
		FragmenterInstructions instructions = new FragmenterInstructions(1, 100);
		assertEquals(1, instructions.maxFragmentsAllowed);
		assertEquals(100, instructions.maxFragmentSize);
	}
	
	@Test
	void testVerifyNullInstructions() {
		FragmenterInstructions instructions = FragmenterInstructions.verify(null);
		assertEquals(FragmenterInstructions.UNLIMITED, instructions.maxFragmentsAllowed);
		assertEquals(FragmenterInstructions.UNLIMITED, instructions.maxFragmentSize);
	}
	
	@Test
	void testVerifyCorrectInstructionsUnlimited() {
		FragmenterInstructions instructions = FragmenterInstructions.verify(new FragmenterInstructions(FragmenterInstructions.UNLIMITED, FragmenterInstructions.UNLIMITED));
		assertEquals(FragmenterInstructions.UNLIMITED, instructions.maxFragmentsAllowed);
		assertEquals(FragmenterInstructions.UNLIMITED, instructions.maxFragmentSize);
	}
	
	@Test
	void testVerifyCorrectInstructionsPositiveValues() {
		FragmenterInstructions instructions = FragmenterInstructions.verify(new FragmenterInstructions(4, 210));
		assertEquals(4, instructions.maxFragmentsAllowed);
		assertEquals(210, instructions.maxFragmentSize);
	}
	
	@Test
	void testVerifyBadFragmentsNumber() {
		var fi = new FragmenterInstructions(-4, 50);
		assertThrows(IllegalArgumentException.class, () -> FragmenterInstructions.verify(fi));
	}
	
	@Test
	void testVerifyBadFragmentSize() {
		var fi = new FragmenterInstructions(4, -50);
		assertThrows(IllegalArgumentException.class, () -> FragmenterInstructions.verify(fi));
	}
	
	@Test
	void testVerifyBadBoth() {
		var fi = new FragmenterInstructions(-180, -50);
		assertThrows(IllegalArgumentException.class, () -> FragmenterInstructions.verify(fi));
	}
}
