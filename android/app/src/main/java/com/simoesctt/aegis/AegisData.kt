package com.simoesctt.aegis

/** Curated AI domains/apps by category. Pure data + logic, unit-tested. */
object AegisData {
    val categories: Map<String, List<String>> = linkedMapOf(
        "chatbots" to listOf("chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com",
            "copilot.microsoft.com", "www.perplexity.ai", "poe.com", "character.ai",
            "chat.deepseek.com", "grok.com", "meta.ai", "duck.ai", "kimi.com", "manus.im"),
        "ai-search" to listOf("www.perplexity.ai", "you.com", "search.brave.com", "kagi.com", "exa.ai", "parallel.ai", "linkup.so", "octen.ai"),
        "ai-image" to listOf("www.midjourney.com", "labs.openai.com", "firefly.adobe.com",
            "leonardo.ai", "ideogram.ai", "stability.ai"),
        "ai-writing" to listOf("www.jasper.ai", "copy.ai", "writesonic.com", "grammarly.com", "quillbot.com"),
        "ai-trackers" to listOf("api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "firecrawl.dev", "tavily.com")
    )

    /** AI apps people may choose to disable/uninstall (guidance only). */
    val aiApps: List<Pair<String, String>> = listOf(
        "ChatGPT" to "com.openai.chatgpt",
        "Claude" to "com.anthropic.claude",
        "Google Gemini" to "com.google.android.apps.bard",
        "Microsoft Copilot" to "com.microsoft.copilot",
        "Perplexity" to "ai.perplexity.app.android",
        "Poe" to "com.poe.android",
        "Character AI" to "ai.character.app"
    )

    fun domainsFor(enabled: Set<String>): List<String> =
        categories.filterKeys { it in enabled }.values.flatten().distinct()

    fun hostsList(enabled: Set<String>): String =
        domainsFor(enabled).joinToString("\n") { "0.0.0.0 $it" }

    fun isAiDomain(host: String, enabled: Set<String>): Boolean =
        domainsFor(enabled).any { host == it || host.endsWith(".$it") }

    /** Honest protection status: the phone app never intercepts traffic. */
    fun statusText(blocklistGenerated: Boolean): String =
        if (blocklistGenerated)
            "Status: BLOCKLIST READY - apply it in Private DNS / Pi-hole / " +
                "AdGuard to turn protection ON."
        else
            "Status: OFF - no blocklist generated yet."

    /** Coverage by category, e.g. "29 domains (chatbots 11, ai-search 4, ...)". */
    fun coverageText(enabled: Set<String>): String {
        if (enabled.isEmpty()) return "0 domains (no categories selected)."
        val perCat = categories.filterKeys { it in enabled }
            .entries.joinToString(", ") { "${it.key} ${it.value.size}" }
        return "${domainsFor(enabled).size} domains ($perCat)."
    }

    const val portalUrl = "https://simoesctt.github.io/aegis-ai-blocker/licence.html"

    /** Legal summary shown in-app. Information only, not legal advice. */
    val legalSummary: String = """
        Copyright (c) 2026 Americo Simoes / OLYSSIPO. All rights reserved.

        Licence: Aegis is source-available, not open source. Personal and
        individual use is permitted under the licence; commercial use,
        redistribution, and packaging by Linux distributions require prior
        written permission. Public visibility of source code is not a grant
        of rights to copy, rename, or resell it.

        Your data is yours. AI crawlers that ignore robots rules and licence
        terms and take protected content may be served decoy data containing
        unique canaries. A canary surfacing in a dataset or model is evidence
        of inclusion from that exact source; server logs are evidence of the
        request. Evidence packs and settlement invoices are generated for the
        owner's approval and are never sent automatically. A canary proves
        inclusion, not a court outcome.

        Data licence: AI operators who want clean, licensed data can buy a
        licence at the portal below (Site US${'$'}99/year, Catalogue US${'$'}999/year).
        Licensed crawlers receive clean content; unlicensed AI gets the decoy.
        No refunds.

        This summary is general information about how Aegis works, not legal
        advice and not a guarantee of any legal result. Laws and small-claims
        limits vary by jurisdiction; consult your own lawyer.
    """.trimIndent()
}
