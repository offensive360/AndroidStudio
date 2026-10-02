package com.offensive360.sast.util

import org.json.JSONObject
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale
import javax.net.ssl.SSLException

/**
 * Reads the expiry date of an O360 access token locally. Access tokens are JWTs whose payload
 * carries an "exp" claim (seconds since the epoch). Nothing is verified here and nothing leaves
 * the IDE: the server stays the only authority. The date is only used to tell the developer WHY
 * a token is refused, instead of a bare "HTTP 401".
 */
object TokenInfo {
    private val DATE: DateTimeFormatter =
        DateTimeFormatter.ofPattern("d MMM yyyy", Locale.ENGLISH).withZone(ZoneId.systemDefault())

    /** Expiry instant of the token, or null when it is not a JWT or carries no "exp" claim. */
    fun expiry(token: String?): Instant? {
        if (token.isNullOrBlank()) return null
        val parts = token.trim().split('.')
        if (parts.size != 3) return null
        return try {
            val payload = String(Base64.getUrlDecoder().decode(parts[1].trimEnd('=')), Charsets.UTF_8)
            val exp = JSONObject(payload).optLong("exp", 0L)
            if (exp > 0L) Instant.ofEpochSecond(exp) else null
        } catch (_: Exception) {
            null
        }
    }

    fun isExpired(token: String?, now: Instant = Instant.now()): Boolean =
        expiry(token)?.isBefore(now) ?: false

    /** Whole days until the token expires; negative once it has expired; null when unknown. */
    fun daysLeft(token: String?, now: Instant = Instant.now()): Long? =
        expiry(token)?.let { Duration.between(now, it).toDays() }

    fun formatDate(instant: Instant): String = DATE.format(instant)

    /** One line for the settings page, shown under the token field. Empty when nothing is known. */
    fun describe(token: String?, now: Instant = Instant.now()): String {
        val exp = expiry(token) ?: return ""
        val days = daysLeft(token, now) ?: return ""
        return when {
            exp.isBefore(now) -> "This token expired on ${formatDate(exp)}. Generate a new one in the O360 console."
            days <= 14 -> "This token expires on ${formatDate(exp)} ($days day${if (days == 1L) "" else "s"} left)."
            else -> "This token is valid until ${formatDate(exp)}."
        }
    }
}

/** Plain-language explanations for the outcomes of a connection test or a scan request. */
object ConnectionAdvice {
    private const val NEW_TOKEN =
        "Generate a new token in the O360 console under Settings → Access Tokens, " +
        "paste it in File → Settings → Tools → O360 SAST and click Apply."

    fun success(token: String?, now: Instant = Instant.now()): String {
        val exp = TokenInfo.expiry(token)
            ?: return "Connection successful. The server accepted your access token."
        val days = TokenInfo.daysLeft(token, now) ?: 0L
        val base = "Connection successful. The server accepted your access token, " +
            "which is valid until ${TokenInfo.formatDate(exp)}."
        return if (days <= 14) {
            "$base It expires in $days day${if (days == 1L) "" else "s"}: generate a new one before then."
        } else {
            base
        }
    }

    /** The server answered, but not with success. */
    fun rejected(code: Int, body: String?, token: String?, now: Instant = Instant.now()): String {
        val exp = TokenInfo.expiry(token)
        return when {
            (code == 401 || code == 403) && body?.contains("LICENSE_", ignoreCase = true) == true ->
                "The O360 server is refusing requests because its licence is not active (HTTP $code). " +
                    "Please contact your O360 administrator."
            code == 401 && exp != null && exp.isBefore(now) ->
                "Your access token expired on ${TokenInfo.formatDate(exp)}. $NEW_TOKEN"
            code == 401 ->
                "The server did not accept this access token (HTTP 401). It was deleted or revoked in the " +
                    "O360 console, was copied incompletely, or was generated on a different O360 server." +
                    (exp?.let { " The token itself is dated valid until ${TokenInfo.formatDate(it)}." } ?: "") +
                    " $NEW_TOKEN"
            code == 403 ->
                "The server refused this request (HTTP 403). Use an access token generated under " +
                    "Settings → Access Tokens in the O360 console; a login session cannot be used here."
            code == 404 ->
                "The server answered HTTP 404. Check the endpoint: it must be the address of your O360 " +
                    "console only, for example https://sast.company.local, without /app/api or a page path."
            code >= 500 ->
                "The O360 server returned HTTP $code. It may be restarting or busy; try again in a minute " +
                    "and contact your O360 administrator if it continues."
            else -> "The server returned HTTP $code. Check the endpoint and the access token."
        }
    }

    /** No answer from the server at all. */
    fun failure(ex: Throwable, allowSelfSigned: Boolean): String = when {
        isCertificateProblem(ex) ->
            if (allowSelfSigned) {
                "A secure connection could not be established with the O360 server (${ex.message ?: "TLS error"}). " +
                    "Check the endpoint and your network proxy."
            } else {
                "The certificate of the O360 server is not trusted by the IDE. This is normal for an " +
                    "on-premise instance with a self-signed or internal certificate. Tick " +
                    "\"Allow self-signed SSL certificates\" and test again."
            }
        ex is SocketTimeoutException ->
            "The server did not answer in time. Check the endpoint and your network or VPN connection."
        ex is UnknownHostException ->
            "The server name could not be resolved. Check the endpoint and your network or VPN connection."
        ex is ConnectException ->
            "The connection was refused. Check the endpoint (address and port) and your network or VPN connection."
        else -> "Connection failed: ${ex.message ?: "unknown error"}"
    }

    fun isCertificateProblem(ex: Throwable): Boolean {
        var current: Throwable? = ex
        var depth = 0
        while (current != null && depth < 8) {
            if (current is SSLException) return true
            val message = current.message ?: ""
            if (message.contains("PKIX", ignoreCase = true) ||
                message.contains("certificate", ignoreCase = true) ||
                message.contains("certification path", ignoreCase = true)
            ) return true
            current = current.cause
            depth++
        }
        return false
    }
}
