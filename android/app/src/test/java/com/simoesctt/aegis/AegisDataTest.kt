package com.simoesctt.aegis

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AegisDataTest {
    @Test fun categoriesPresent() {
        assertEquals(5, AegisData.categories.size)
        assertTrue(AegisData.categories.getValue("chatbots").contains("chatgpt.com"))
    }
    @Test fun domainsDeduped() {
        val all = AegisData.domainsFor(AegisData.categories.keys)
        assertEquals(all.size, all.distinct().size)
        assertTrue(all.size >= 28)
    }
    @Test fun hostsFormat() {
        assertTrue(AegisData.hostsList(setOf("chatbots")).lines().all { it.startsWith("0.0.0.0 ") })
    }
    @Test fun aiDomainMatch() {
        assertTrue(AegisData.isAiDomain("chatgpt.com", setOf("chatbots")))
        assertFalse(AegisData.isAiDomain("example.com", setOf("chatbots")))
        assertFalse(AegisData.isAiDomain("chatgpt.com", setOf("ai-writing")))
    }
}
