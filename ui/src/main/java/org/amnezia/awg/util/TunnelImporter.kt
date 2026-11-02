/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.util

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import android.util.Log
import androidx.fragment.app.FragmentManager
import org.amnezia.awg.Application
import org.amnezia.awg.R
import org.amnezia.awg.fragment.ConfigNamingDialogFragment
import org.amnezia.awg.model.ObservableTunnel
import org.amnezia.awg.config.Config
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream

object TunnelImporter {
    suspend fun importTunnel(contentResolver: ContentResolver, uri: Uri, messageCallback: (CharSequence) -> Unit) = withContext(Dispatchers.IO) {
        val context = Application.get().applicationContext
        val futureTunnels = ArrayList<Deferred<ObservableTunnel>>()
        val throwables = ArrayList<Throwable>()
        try {
            val columns = arrayOf(OpenableColumns.DISPLAY_NAME)
            var name = ""
            contentResolver.query(uri, columns, null, null, null)?.use { cursor ->
                if (cursor.moveToFirst() && !cursor.isNull(0)) {
                    name = cursor.getString(0)
                }
            }
            if (name.isEmpty()) {
                name = Uri.decode(uri.lastPathSegment)
            }
            var idx = name.lastIndexOf('/')
            if (idx >= 0) {
                require(idx < name.length - 1) { context.getString(R.string.illegal_filename_error, name) }
                name = name.substring(idx + 1)
            }
            val isZip = name.lowercase().endsWith(".zip")
            if (name.lowercase().endsWith(".conf")) {
                name = name.substring(0, name.length - ".conf".length)
            } else {
                require(isZip) { context.getString(R.string.bad_extension_error) }
            }

            if (isZip) {
                ZipInputStream(contentResolver.openInputStream(uri)).use { zip ->
                    val reader = BufferedReader(InputStreamReader(zip, StandardCharsets.UTF_8))
                    var entry: ZipEntry?
                    while (true) {
                        entry = zip.nextEntry ?: break
                        name = entry.name
                        idx = name.lastIndexOf('/')
                        if (idx >= 0) {
                            if (idx >= name.length - 1) {
                                continue
                            }
                            name = name.substring(name.lastIndexOf('/') + 1)
                        }
                        if (name.lowercase().endsWith(".conf")) {
                            name = name.substring(0, name.length - ".conf".length)
                        } else {
                            continue
                        }
                        try {
                            Config.parse(reader)
                        } catch (e: Throwable) {
                            throwables.add(e)
                            null
                        }?.let {
                            val nameCopy = name
                            futureTunnels.add(async(SupervisorJob()) { Application.getTunnelManager().create(nameCopy, it) })
                        }
                    }
                }
            } else {
                futureTunnels.add(async(SupervisorJob()) { Application.getTunnelManager().create(name, Config.parse(contentResolver.openInputStream(uri)!!)) })
            }

            if (futureTunnels.isEmpty()) {
                if (throwables.size == 1) {
                    throw throwables[0]
                } else {
                    require(throwables.isNotEmpty()) { context.getString(R.string.no_configs_error) }
                }
            }
            val tunnels = futureTunnels.mapNotNull {
                try {
                    it.await()
                } catch (e: Throwable) {
                    throwables.add(e)
                    null
                }
            }
            withContext(Dispatchers.Main.immediate) { onTunnelImportFinished(tunnels, throwables, messageCallback) }
        } catch (e: Throwable) {
            withContext(Dispatchers.Main.immediate) { onTunnelImportFinished(emptyList(), listOf(e), messageCallback) }
        }
    }

    // wg-obfuscator config scanned before its WireGuard config (two QR codes from
    // WireGuard Obfuscator Easy): kept for a while and merged into the next import.
    private var pendingObfuscator: String? = null
    private var pendingObfuscatorTime = 0L
    private const val PENDING_OBFUSCATOR_TTL_MS = 15 * 60 * 1000L

    suspend fun importTunnel(parentFragmentManager: FragmentManager, configText: String, messageCallback: (CharSequence) -> Unit) {
        val context = Application.get().applicationContext
        // Diagnostics without secrets: section headers and the code points the text starts with.
        Log.i(TAG, "QR import: ${configText.length} chars, starts with " +
                configText.take(4).map { "U+%04X".format(it.code) } +
                ", headers " + configText.lines().map { it.trim() }.filter { it.contains('[') })
        // Not a config at all (e.g. a barcode misread): ask to scan again instead of a parse error.
        if (!configText.contains('[') || !configText.contains('=')) {
            messageCallback(context.getString(R.string.qr_not_a_config))
            return
        }
        try {
            // Second QR of WireGuard Obfuscator Easy: only the wg-obfuscator settings.
            val obfuscator = Config.parseStandaloneObfuscator(configText)
            if (obfuscator != null) {
                applyObfuscatorConfig(configText, obfuscator, messageCallback)
                return
            }

            // Ensure the config text is parseable before proceeding…
            val config = Config.parse(ByteArrayInputStream(configText.toByteArray(StandardCharsets.UTF_8)))

            var text = configText
            val pending = pendingObfuscator
            val pendingPort = pending?.let { Config.parseStandaloneObfuscator(it)?.get("source-lport") }
            if (pending != null && System.currentTimeMillis() - pendingObfuscatorTime < PENDING_OBFUSCATOR_TTL_MS &&
                Config.pointsAtLocalObfuscator(config, pendingPort)) {
                text = configText + "\n" + pending
                Config.parse(ByteArrayInputStream(text.toByteArray(StandardCharsets.UTF_8)))
                pendingObfuscator = null
                messageCallback(context.getString(R.string.obfuscator_import_merged))
            } else if (Config.pointsAtLocalObfuscator(config, null) && !config.`interface`.obfuscatorKey.isPresent) {
                // Both QR codes are usually on screen at once and the camera keeps picking the
                // first one: do not create a duplicate, ask to aim at the second code instead.
                val privateKey = config.`interface`.keyPair.privateKey.toBase64()
                val existing = Application.getTunnelManager().getTunnels().firstOrNull { tunnel ->
                    try {
                        tunnel.getConfigAsync().`interface`.keyPair.privateKey.toBase64() == privateKey
                    } catch (e: Throwable) {
                        false
                    }
                }
                if (existing != null) {
                    messageCallback(context.getString(R.string.obfuscator_import_already, existing.name))
                    return
                }
                messageCallback(context.getString(R.string.obfuscator_import_scan_second))
            }

            // Config text is valid, now create the tunnel…
            ConfigNamingDialogFragment.newInstance(text).show(parentFragmentManager, null)
        } catch (e: Throwable) {
            onTunnelImportFinished(emptyList(), listOf<Throwable>(e), messageCallback)
        }
    }

    /**
     * Folds a standalone wg-obfuscator config into the tunnel that sends to the local obfuscator
     * port, or keeps it until that tunnel is imported.
     */
    private suspend fun applyObfuscatorConfig(text: String, obfuscator: Map<String, String>, messageCallback: (CharSequence) -> Unit) {
        val context = Application.get().applicationContext
        val port = obfuscator["source-lport"]
        val candidates = Application.getTunnelManager().getTunnels().filter { tunnel ->
            try {
                Config.pointsAtLocalObfuscator(tunnel.getConfigAsync(), port)
            } catch (e: Throwable) {
                false
            }
        }
        when (candidates.size) {
            1 -> {
                val tunnel = candidates[0]
                val merged = withContext(Dispatchers.IO) {
                    val combined = tunnel.getConfigAsync().toAwgQuickString() + "\n" + text
                    Config.parse(ByteArrayInputStream(combined.toByteArray(StandardCharsets.UTF_8)))
                }
                tunnel.setConfigAsync(merged)
                pendingObfuscator = null
                messageCallback(context.getString(R.string.obfuscator_import_applied, tunnel.name))
            }
            0 -> {
                pendingObfuscator = text
                pendingObfuscatorTime = System.currentTimeMillis()
                messageCallback(context.getString(R.string.obfuscator_import_pending))
            }
            else -> {
                pendingObfuscator = text
                pendingObfuscatorTime = System.currentTimeMillis()
                messageCallback(context.getString(R.string.obfuscator_import_ambiguous, candidates.size))
            }
        }
    }

    private fun onTunnelImportFinished(tunnels: List<ObservableTunnel>, throwables: Collection<Throwable>, messageCallback: (CharSequence) -> Unit) {
        val context = Application.get().applicationContext
        var message = ""
        for (throwable in throwables) {
            val error = ErrorMessages[throwable]
            message = context.getString(R.string.import_error, error)
            Log.e(TAG, message, throwable)
        }
        if (tunnels.size == 1 && throwables.isEmpty())
            message = context.getString(R.string.import_success, tunnels[0].name)
        else if (tunnels.isEmpty() && throwables.size == 1)
        else if (throwables.isEmpty())
            message = context.resources.getQuantityString(
                R.plurals.import_total_success,
                tunnels.size, tunnels.size
            )
        else if (!throwables.isEmpty())
            message = context.resources.getQuantityString(
                R.plurals.import_partial_success,
                tunnels.size + throwables.size,
                tunnels.size, tunnels.size + throwables.size
            )

        messageCallback(message)
    }

    private const val TAG = "AmneziaWG/TunnelImporter"
}