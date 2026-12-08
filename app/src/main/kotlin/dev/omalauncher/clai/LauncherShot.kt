package dev.omalauncher.clai

import android.app.Activity
import android.graphics.Bitmap
import android.os.Handler
import android.os.Looper
import android.view.PixelCopy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.File
import java.lang.ref.WeakReference
import kotlin.coroutines.resume

/**
 * Jai's fork: `omalauncher screenshot [file]` in the guest. PixelCopy of the launcher's own window, so it needs no
 * permission and shows nothing but the launcher's home (its widgets included), and only while home is in front:
 * MainActivity reports [resumed]. Clai uses it to check the phone's home remotely.
 */
object LauncherShot {
    private var front: WeakReference<Activity>? = null

    /** MainActivity's onResume (the activity) and onPause (null). */
    fun resumed(activity: Activity?) {
        front = activity?.let(::WeakReference)
    }

    /** The PNG written to [out], or why not. */
    suspend fun capture(out: File): Result<File> {
        val activity = front?.get()?.takeIf { !it.isFinishing } ?: return Result.failure(IllegalStateException("home isn't showing"))
        val view = activity.window.decorView
        if (view.width == 0 || view.height == 0) return Result.failure(IllegalStateException("home isn't laid out"))
        val bitmap = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
        val code =
            withContext(Dispatchers.Main) {
                suspendCancellableCoroutine { cont ->
                    PixelCopy.request(activity.window, bitmap, { cont.resume(it) }, Handler(Looper.getMainLooper()))
                }
            }
        if (code != PixelCopy.SUCCESS) return Result.failure(IllegalStateException("PixelCopy failed ($code)"))
        return withContext(Dispatchers.IO) {
            runCatching {
                out.parentFile?.mkdirs()
                out.outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }
                bitmap.recycle()
                out
            }
        }
    }
}
