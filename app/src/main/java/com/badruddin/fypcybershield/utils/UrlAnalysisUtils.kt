package com.badruddin.fypcybershield.utils

import java.net.IDN
import java.net.URI
import java.util.Locale
import kotlin.math.min

/**
 * Heuristic URL analysis loop for phishing / social-engineering mitigation.
 *
 * Main flow:
 * 1. Extract the first URL-like token from arbitrary input text.
 * 2. Parse the hostname safely.
 * 3. Apply weighted heuristics for phishing red flags:
 *    - raw IP hostnames
 *    - excessive subdomains
 *    - typo-squatting of major brands
 *    - URL shorteners
 *    - suspicious URL formatting tricks
 * 4. Return a bounded risk score [0, 100].
 *
 * This is intentionally heuristic, not a hard classifier.
 */
object UrlAnalysisUtils {

    private val urlRegex = Regex(
        pattern = """(?i)\b((?:https?://|www\.)[^\s<>"'()]+|[a-z0-9-]+\.[a-z]{2,}(?:/[^\s<>"']*)?)""",
    )

    private val ipv4Regex = Regex(
        """^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$"""
    )

    private val ipv6Regex = Regex("""^\[[0-9a-fA-F:]+]$|^[0-9a-fA-F:]+$""")

    /**
     * Common phishing brands to compare against via edit-distance / token tricks.
     * Keep this list focused on heavily abused targets.
     */
    private val protectedBrands = setOf(
        "google", "gmail", "apple", "microsoft", "outlook", "office365",
        "paypal", "amazon", "facebook", "instagram", "whatsapp", "telegram",
        "netflix", "discord", "dropbox", "github", "gitlab", "linkedin",
        "bankofamerica", "chase", "wellsfargo", "hsbc"
    )

    /**
     * Frequently abused shortener domains.
     */
    private val shortenerDomains = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly",
        "buff.ly", "rb.gy", "cutt.ly", "rebrand.ly", "shorturl.at"
    )

    data class UrlRiskResult(
        val originalInput: String,
        val extractedUrl: String?,
        val normalizedUrl: String?,
        val host: String?,
        val riskScore: Int,
        val redFlags: List<String>,
    )

    /**
     * Analyze arbitrary text for a URL and return a phishing-risk score [0..100].
     */
    fun analyzeUrlRisk(input: String): UrlRiskResult {
        val extracted = extractUrl(input) ?: return UrlRiskResult(
            originalInput = input,
            extractedUrl = null,
            normalizedUrl = null,
            host = null,
            riskScore = 0,
            redFlags = listOf("No URL detected"),
        )

        val normalizedUrl = normalizeUrl(extracted)
        val host = parseHost(normalizedUrl) ?: return UrlRiskResult(
            originalInput = input,
            extractedUrl = extracted,
            normalizedUrl = normalizedUrl,
            host = null,
            riskScore = 40,
            redFlags = listOf("Malformed or unparsable URL"),
        )

        val flags = mutableListOf<String>()
        var score = 0

        val asciiHost = runCatching { IDN.toASCII(host) }.getOrDefault(host)
            .lowercase(Locale.US)
            .trim('.')

        val labels = asciiHost.split('.').filter { it.isNotBlank() }
        val registrableGuess = guessRegistrableDomain(labels)

        // 1) IP-based hostname
        if (isIpAddressHost(asciiHost)) {
            score += 35
            flags += "IP-based hostname"
        }

        // 2) Excessive subdomains
        val subdomainCount = maxOf(0, labels.size - 2)
        when {
            subdomainCount >= 5 -> {
                score += 25
                flags += "Excessive subdomains ($subdomainCount)"
            }
            subdomainCount >= 3 -> {
                score += 15
                flags += "Multiple subdomains ($subdomainCount)"
            }
        }

        // 3) URL shortener
        if (asciiHost in shortenerDomains || registrableGuess in shortenerDomains) {
            score += 30
            flags += "URL shortener domain"
        }

        // 4) Typo-squatting of major brands
        val typoBrand = detectTyposquat(asciiHost, labels)
        if (typoBrand != null) {
            score += typoBrand.weight
            flags += typoBrand.reason
        }

        // 5) Suspicious formatting / obfuscation
        val formattingScore = analyzeFormatting(normalizedUrl, asciiHost, labels, flags)
        score += formattingScore

        return UrlRiskResult(
            originalInput = input,
            extractedUrl = extracted,
            normalizedUrl = normalizedUrl,
            host = asciiHost,
            riskScore = score.coerceIn(0, 100),
            redFlags = if (flags.isEmpty()) listOf("No major phishing indicators found") else flags,
        )
    }

    /**
     * Extract the first URL-like token from free-form text.
     */
    fun extractUrl(input: String): String? =
        urlRegex.find(input)?.groupValues?.getOrNull(1)?.trim()

    private fun normalizeUrl(raw: String): String =
        if (raw.startsWith("http://", true) || raw.startsWith("https://", true)) {
            raw
        } else {
            "https://$raw"
        }

    private fun parseHost(url: String): String? =
        runCatching { URI(url).host }
            .getOrNull()
            ?.removePrefix("www.")
            ?.lowercase(Locale.US)

    private fun isIpAddressHost(host: String): Boolean =
        ipv4Regex.matches(host) || ipv6Regex.matches(host)

    private fun guessRegistrableDomain(labels: List<String>): String =
        when {
            labels.size >= 2 -> labels.takeLast(2).joinToString(".")
            else -> labels.joinToString(".")
        }

    private data class BrandHit(val weight: Int, val reason: String)

    private fun detectTyposquat(host: String, labels: List<String>): BrandHit? {
        val flattened = host.replace(".", "")

        for (brand in protectedBrands) {
            // Direct suspicious embedding: e.g. paypal-login-security.example.com
            if (labels.any { it != brand && it.contains(brand) }) {
                return BrandHit(
                    weight = 20,
                    reason = "Brand keyword embedded in subdomain ($brand)"
                )
            }

            // Homoglyph-ish / typo distance on label tokens
            val closeLabel = labels.firstOrNull { label ->
                label != brand &&
                    label.length in (brand.length - 2)..(brand.length + 2) &&
                    levenshteinDistance(normalizeForBrandCompare(label), brand) in 1..2
            }
            if (closeLabel != null) {
                return BrandHit(
                    weight = 35,
                    reason = "Possible typo-squatting of major brand ($closeLabel ~ $brand)"
                )
            }

            // Flattened combo tricks like paypa1support-secure
            if (flattened != brand &&
                flattened.contains(brand.take(min(brand.length, 5))) &&
                levenshteinDistance(normalizeForBrandCompare(flattened.take(brand.length)), brand) in 1..2
            ) {
                return BrandHit(
                    weight = 25,
                    reason = "Brand-like hostname pattern detected ($brand)"
                )
            }
        }
        return null
    }

    private fun analyzeFormatting(
        normalizedUrl: String,
        host: String,
        labels: List<String>,
        flags: MutableList<String>,
    ): Int {
        var score = 0

        if (normalizedUrl.contains("@")) {
            score += 20
            flags += "Contains '@' user-info obfuscation"
        }

        if (normalizedUrl.count { it == '-' } >= 4) {
            score += 10
            flags += "High hyphen usage in URL"
        }

        if (normalizedUrl.length >= 120) {
            score += 10
            flags += "Unusually long URL"
        }

        if (host.any { it.isDigit() } && host.any { it.isLetter() }) {
            score += 8
            flags += "Mixed letters and numbers in hostname"
        }

        if (labels.any { label -> label.length >= 25 }) {
            score += 8
            flags += "Overly long hostname label"
        }

        val suspiciousTerms = listOf(
            "login", "verify", "secure", "account", "update", "billing",
            "password", "wallet", "unlock", "confirm", "auth"
        )
        val lowerUrl = normalizedUrl.lowercase(Locale.US)
        val matchedTerms = suspiciousTerms.filter { lowerUrl.contains(it) }
        if (matchedTerms.size >= 2) {
            score += 12
            flags += "Multiple phishing-themed keywords (${matchedTerms.take(3).joinToString()})"
        }

        return score
    }

    /**
     * Normalize common lookalike substitutions before edit-distance comparison.
     */
    private fun normalizeForBrandCompare(value: String): String =
        value.lowercase(Locale.US)
            .replace('0', 'o')
            .replace('1', 'l')
            .replace('3', 'e')
            .replace('4', 'a')
            .replace('5', 's')
            .replace('7', 't')
            .replace("-", "")
            .replace("_", "")

    /**
     * Small, allocation-aware Levenshtein implementation.
     */
    private fun levenshteinDistance(a: String, b: String): Int {
        if (a == b) return 0
        if (a.isEmpty()) return b.length
        if (b.isEmpty()) return a.length

        val previous = IntArray(b.length + 1) { it }
        val current = IntArray(b.length + 1)

        for (i in a.indices) {
            current[0] = i + 1
            for (j in b.indices) {
                val cost = if (a[i] == b[j]) 0 else 1
                current[j + 1] = minOf(
                    current[j] + 1,
                    previous[j + 1] + 1,
                    previous[j] + cost,
                )
            }
            for (j in previous.indices) {
                previous[j] = current[j]
            }
        }
        return previous[b.length]
    }
}
