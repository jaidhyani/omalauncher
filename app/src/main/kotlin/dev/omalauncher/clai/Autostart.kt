package dev.omalauncher.clai

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import androidx.annotation.WorkerThread
import dev.omalauncher.App
import dev.omalauncher.linux.Proot
import dev.omalauncher.linux.shellQuote

/**
 * Jai's fork: each executable in the guest's ~/.config/omalauncher/autostart.d starts once per Linux start (after
 * boot, an app restart, a reinstall of Linux, or a stop and start in settings), detached and kept alive the way a
 * Linux app's window is (keepChildren), so it isn't tied to any terminal. Its output goes to
 * ~/.local/state/omalauncher/autostart/<name>.log. Stopping Linux stops them with the rest. A Linux the user
 * stopped stays stopped. Clai's phone listener (`clai listen --ensure`) is the first user; anything in the guest
 * can write here, as it can already run anything, so this adds start-at-boot and nothing more.
 */
object Autostart {
    private const val TAG = "autostart"
    const val DIR = "${Proot.GUEST_HOME}/.config/omalauncher/autostart.d"
    const val LOGS = "${Proot.GUEST_HOME}/.local/state/omalauncher/autostart"

    @WorkerThread
    fun run(proot: Proot) {
        val dir = proot.hostFile(DIR)
        dir.mkdirs()
        val entries = dir.listFiles().orEmpty().filter { it.isFile && it.canExecute() && !it.name.startsWith(".") }.sortedBy { it.name }
        if (entries.isEmpty()) return
        proot.hostFile(LOGS).mkdirs()
        for (f in entries) {
            val log = "$LOGS/${f.name}.log"
            val script = "echo \"== started $(date)\" >> ${shellQuote(log)}; exec ${shellQuote("$DIR/${f.name}")} </dev/null >> ${shellQuote(log)} 2>&1"
            runCatching {
                proot
                    .process(script, keepChildren = true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start()
            }.onSuccess { Log.i(TAG, "started ${f.name}") }.onFailure { Log.w(TAG, "cannot start ${f.name}", it) }
        }
    }
}

/**
 * `dev.omalauncher.jai.ENSURE_AUTOSTART`, exported and payload-free, for Clai's companion app to wake the phone
 * listener: starts the launcher's runtime (and so Linux) if it isn't running, or runs autostart.d again if Linux is
 * up. The entries are expected to be idempotent (`--ensure`); the intent carries nothing they act on.
 */
class AutostartReceiver : BroadcastReceiver() {
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        val app = context.applicationContext as? App ?: return
        app.runtime.ensureAutostart()
    }
}
