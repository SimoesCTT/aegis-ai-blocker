package com.simoesctt.aegis

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Aegis Android: VPN-free, offline. Generates per-category AI blocklists to
 * use with Private DNS / Pi-hole / AdGuard, and guidance for disabling AI
 * apps. It does NOT intercept traffic and no data leaves the device.
 * Reporting is therefore honest coverage/activity reporting: blocked hits
 * happen at the DNS layer and are counted there, never invented here.
 * Honest limit: it cannot remove AI inside closed apps.
 */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val gold = Color.rgb(212, 175, 55)
        val cream = Color.rgb(236, 226, 200)
        val prefs = getSharedPreferences("aegis_report", Context.MODE_PRIVATE)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.rgb(10, 9, 7))
            setPadding(48, 48, 48, 48)
        }
        fun text(s: String, size: Float, color: Int = cream) =
            TextView(this).apply { text = s; textSize = size; setTextColor(color); setPadding(0, 8, 0, 8) }
        root.addView(text("AEGIS", 34f, gold))
        root.addView(text("Block AI everywhere. One shield.", 16f))

        // ---- Reporting ----
        root.addView(text("REPORT", 20f, gold))
        val statusView = text("", 16f)
        val blockedView = text("", 14f)
        val coverageView = text("", 14f)
        val lastView = text("", 14f)
        listOf(statusView, blockedView, coverageView, lastView).forEach { root.addView(it) }

        val boxes = AegisData.categories.keys.map { cat ->
            CheckBox(this).apply {
                text = cat; isChecked = true; setTextColor(cream)
            }
        }
        fun selected() = boxes.filter { it.isChecked }.map { it.text.toString() }.toSet()
        fun refreshReport() {
            val lastMs = prefs.getLong("last_generated_ms", 0L)
            val genCount = prefs.getInt("generate_count", 0)
            val sel = selected()
            statusView.text = AegisData.statusText(lastMs > 0)
            blockedView.text = "Blocked on this phone: 0 recorded. Aegis intercepts " +
                "nothing; your Private DNS / Pi-hole / AdGuard does the blocking, " +
                "so blocked hits are counted there, not here. No numbers are invented."
            coverageView.text = "Coverage selected: " + AegisData.coverageText(sel)
            lastView.text = if (lastMs == 0L)
                "Last activity: none yet. Generate a blocklist below to start."
            else {
                val when_ = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date(lastMs))
                "Last activity: blocklist generated $when_ " +
                    "(${prefs.getInt("last_domain_count", 0)} domains, " +
                    "${prefs.getString("last_categories", "")}); generated $genCount time(s) total."
            }
        }
        boxes.forEach { box ->
            box.setOnCheckedChangeListener { _, _ -> refreshReport() }
        }

        root.addView(text(
            "Pick categories, copy the blocklist into your Private DNS / Pi-hole / " +
            "AdGuard setup. Aegis itself intercepts nothing and sends nothing: " +
            "no internet permission, no VPN, no account.", 14f))
        boxes.forEach { root.addView(it) }
        val output = text("", 12f)
        root.addView(Button(this).apply {
            text = "Generate + copy blocklist"
            setOnClickListener {
                val enabled = selected()
                val list = AegisData.hostsList(enabled)
                output.text = list
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("Aegis blocklist", list))
                prefs.edit()
                    .putLong("last_generated_ms", System.currentTimeMillis())
                    .putInt("generate_count", prefs.getInt("generate_count", 0) + 1)
                    .putInt("last_domain_count", AegisData.domainsFor(enabled).size)
                    .putString("last_categories", enabled.sorted().joinToString(", "))
                    .apply()
                refreshReport()
                Toast.makeText(this@MainActivity, "Blocklist copied", Toast.LENGTH_SHORT).show()
            }
        })
        root.addView(text("Private DNS: Settings > Network > Private DNS, enter your " +
            "Pi-hole/AdGuard Home hostname. Blocking a domain breaks that service " +
            "entirely - your choice, per category.", 14f))
        root.addView(text("AI apps you can disable/uninstall (Settings > Apps):", 16f, gold))
        for ((name, pkg) in AegisData.aiApps) root.addView(text("$name  ($pkg)", 13f))
        root.addView(text("Honest limit: Aegis cannot remove AI inside closed apps, " +
            "and cannot detect all AI-generated content.", 13f))

        // ---- Legal ----
        root.addView(text("LEGAL", 20f, gold))
        root.addView(text(AegisData.legalSummary, 13f))
        root.addView(Button(this).apply {
            text = "Open data licence portal"
            setOnClickListener {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(AegisData.portalUrl)))
            }
        })
        root.addView(text(AegisData.portalUrl, 12f))
        root.addView(output)
        refreshReport()
        setContentView(ScrollView(this).apply { addView(root) })
    }
}
