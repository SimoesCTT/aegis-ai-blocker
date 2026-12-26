package com.simoesctt.aegis

/** Curated AI domains/apps by category. Pure data + logic, unit-tested. */
object AegisData {
    val categories: Map<String, List<String>> = linkedMapOf(
        "chatbots" to listOf("chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com",
            "copilot.microsoft.com", "www.perplexity.ai", "poe.com", "character.ai",
            "chat.deepseek.com", "grok.com", "meta.ai"),
        "ai-search" to listOf("www.perplexity.ai", "you.com", "search.brave.com", "kagi.com"),
        "ai-image" to listOf("www.midjourney.com", "labs.openai.com", "firefly.adobe.com",
            "leonardo.ai", "ideogram.ai", "stability.ai"),
        "ai-writing" to listOf("www.jasper.ai", "copy.ai", "writesonic.com", "grammarly.com", "quillbot.com"),
        "ai-trackers" to listOf("api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com")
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
}
