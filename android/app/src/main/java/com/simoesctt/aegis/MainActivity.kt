package com.simoesctt.aegis

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Color
import android.os.Bundle
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/**
 * Aegis Android: VPN-free, offline. Generates per-category AI blocklists to
 * use with Private DNS / Pi-hole / AdGuard, and guidance for disabling AI
 * apps. It does NOT intercept traffic and no data leaves the device.
 * Honest limit: it cannot remove AI inside closed apps.
 */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val gold = Color.rgb(212, 175, 55)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.rgb(10, 9, 7))
            setPadding(48, 48, 48, 48)
        }
        fun text(s: String, size: Float, color: Int = Color.rgb(236, 226, 200)) =
            TextView(this).apply { text = s; textSize = size; setTextColor(color) }
        root.addView(text("AEGIS", 34f, gold))
        root.addView(text("Block AI everywhere. One shield.", 16f))
        root.addView(text(
            "Pick categories, copy the blocklist into your Private DNS / Pi-hole / " +
            "AdGuard setup. Aegis itself intercepts nothing and sends nothing: " +
            "no internet permission, no VPN, no account.", 14f))
        val boxes = AegisData.categories.keys.map { cat ->
            CheckBox(this).apply {
                text = cat; isChecked = true; setTextColor(Color.rgb(236, 226, 200))
            }.also { root.addView(it) }
        }
        val output = text("", 12f)
        root.addView(Button(this).apply {
            text = "Generate + copy blocklist"
            setOnClickListener {
                val enabled = boxes.filter { it.isChecked }.map { it.text.toString() }.toSet()
                val list = AegisData.hostsList(enabled)
                output.text = list
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("Aegis blocklist", list))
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
        root.addView(output)
        setContentView(ScrollView(this).apply { addView(root) })
    }
}
