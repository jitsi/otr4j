package net.java.otr4j.crypto;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for Socialist Millionaire Protocol.
 *
 * @author Danny van Heumen
 */
class SMTest {
    @Test
    void testCheckGroupElemValid() {
        assertFalse(SM.checkGroupElem(BigInteger.TEN));
    }

    @Test
    void testCheckGroupElemJustValidLowerBound() {
        assertFalse(SM.checkGroupElem(BigInteger.valueOf(2L)));
    }

    @Test
    void testCheckGroupElemTooSmall() {
        assertTrue(SM.checkGroupElem(BigInteger.ONE));
    }

    @Test
    void testCheckGroupElemJustValidUpperBound() {
        assertFalse(SM.checkGroupElem(SM.MODULUS_MINUS_2));
    }

    @Test
    void testCheckGroupElemTooLarge() {
        assertTrue(SM.checkGroupElem(SM.MODULUS_MINUS_2.add(BigInteger.ONE)));
    }

    @Test
    void testCheckExponValid() {
        assertFalse(SM.checkExpon(BigInteger.TEN));
    }

    @Test
    void testCheckExponJustValidLowerBound() {
        assertFalse(SM.checkExpon(BigInteger.ONE));
    }

    @Test
    void testCheckExponTooSmall() {
        assertTrue(SM.checkExpon(BigInteger.ZERO));
    }

    @Test
    void testCheckExponJustValidUpperBound() {
        assertFalse(SM.checkExpon(SM.ORDER_S.subtract(BigInteger.ONE)));
    }

    @Test
    void testCheckExponTooLarge() {
        assertTrue(SM.checkExpon(SM.ORDER_S));
    }
}
