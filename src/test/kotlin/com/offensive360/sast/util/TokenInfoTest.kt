package com.offensive360.sast.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.util.Base64
import javax.net.ssl.SSLHandshakeException

class TokenInfoTest {
    private val now: Instant = Instant.parse("2026-10-02T09:00:00Z")

    private fun jwt(exp: Long?): String {
        val enc = Base64.getUrlEncoder().withoutPadding()
        val header = enc.encodeToString("""{"alg":"HS256","typ":"JWT"}""".toByteArray())
        val claims = if (exp == null) """{"Id":"1","role":"External"}""" else """{"Id":"1","role":"External","exp":$exp}"""
        return "$header.${enc.encodeToString(claims.toByteArray())}.c2lnbmF0dXJl"
    }

    @Test
    fun expiredTokenIsRecognisedAndExplainedWithItsDate() {
        val expired = jwt(Instant.parse("2026-09-27T10:00:00Z").epochSecond)
        assertTrue(TokenInfo.isExpired(expired, now))
        val message = ConnectionAdvice.rejected(401, "", expired, now)
        assertTrue(message, message.startsWith("Your access token expired on 27 Sep 2026."))
        assertTrue(message, message.contains("Settings → Access Tokens"))
        assertTrue(TokenInfo.describe(expired, now).startsWith("This token expired on 27 Sep 2026"))
    }

    @Test
    fun validTokenRejectedByTheServerIsNotCalledExpired() {
        val valid = jwt(Instant.parse("2031-03-17T10:00:00Z").epochSecond)
        assertFalse(TokenInfo.isExpired(valid, now))
        val message = ConnectionAdvice.rejected(401, "", valid, now)
        assertTrue(message, message.startsWith("The server did not accept this access token (HTTP 401)."))
        assertTrue(message, message.contains("valid until 17 Mar 2031"))
        assertEquals("This token is valid until 17 Mar 2031.", TokenInfo.describe(valid, now))
        assertTrue(ConnectionAdvice.success(valid, now).contains("valid until 17 Mar 2031"))
    }

    @Test
    fun tokenAboutToExpireWarnsWithTheDaysLeft() {
        val soon = jwt(Instant.parse("2026-10-07T12:00:00Z").epochSecond)
        assertEquals(5L, TokenInfo.daysLeft(soon, now))
        assertTrue(TokenInfo.describe(soon, now).contains("5 days left"))
        assertTrue(ConnectionAdvice.success(soon, now).contains("expires in 5 days"))
    }

    @Test
    fun nonJwtOrMalformedTokensNeverThrowAndCarryNoDate() {
        for (token in listOf(null, "", "abc", "a.b", "a.b.c", "a.!!!.c", jwt(null))) {
            assertNull(TokenInfo.expiry(token))
            assertFalse(TokenInfo.isExpired(token, now))
            assertEquals("", TokenInfo.describe(token, now))
        }
        assertTrue(ConnectionAdvice.rejected(401, null, "abc", now).startsWith("The server did not accept this access token"))
    }

    @Test
    fun licenceLockAndOtherStatusCodesGetTheirOwnExplanation() {
        val valid = jwt(Instant.parse("2031-03-17T10:00:00Z").epochSecond)
        assertTrue(ConnectionAdvice.rejected(403, """{"error":"LICENSE_REQUIRED"}""", valid, now).contains("licence is not active"))
        assertTrue(ConnectionAdvice.rejected(403, "", valid, now).contains("HTTP 403"))
        assertTrue(ConnectionAdvice.rejected(404, "", valid, now).contains("without /app/api"))
        assertTrue(ConnectionAdvice.rejected(502, "", valid, now).contains("HTTP 502"))
    }

    @Test
    fun untrustedCertificatePointsToTheSelfSignedOption() {
        val pkix = SSLHandshakeException("(certificate_unknown) PKIX path building failed: unable to find valid certification path to requested target")
        assertTrue(ConnectionAdvice.isCertificateProblem(RuntimeException("wrapped", pkix)))
        assertTrue(ConnectionAdvice.failure(pkix, allowSelfSigned = false).contains("Allow self-signed SSL certificates"))
        assertFalse(ConnectionAdvice.failure(java.net.ConnectException("refused"), false).contains("self-signed"))
    }
}
