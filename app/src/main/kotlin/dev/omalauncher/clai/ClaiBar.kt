package dev.omalauncher.clai

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import android.util.Log
import android.widget.Toast
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.omalauncher.R
import dev.omalauncher.linux.Proot
import dev.omalauncher.linux.shellQuote
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.TimeUnit

/**
 * Jai's fork: the prompt bar's Clai mode. What Jai types or says there goes to Clai (`clai ask --thread home` in
 * the guest), signed with a hardware key that needs his face or fingerprint for every signature. That is what lets
 * mini tell his words from anything else on the phone: every guest process runs as this app's uid, reaches
 * keystore through /dev/binder, and could sign with a key that didn't need him. The wire format and mini's checks
 * are in clai's phone-agent/README.md (Trust).
 *
 * Only [send] signs, and only the prompt bar calls it (its keyboard submit and its hold-to-talk). OWL's ask(), the
 * drawer, intents and the `omalauncher` bridge never reach it.
 */
class ClaiBar(
    private val context: Context,
    private val proot: Proot,
    private val scope: CoroutineScope,
) {
    private val choiceFile get() = File(proot.launcherConfig, "clai-bar")
    private val cli get() = proot.hostFile(CLI)

    /** The `clai` command is installed in Linux (clai's phone-agent setup). */
    val available: Boolean get() = cli.isFile

    var chosen by mutableStateOf(false)
        private set

    fun load() {
        chosen = runCatching { choiceFile.readText().trim() == "on" }.getOrDefault(false)
    }

    fun choose(on: Boolean) {
        chosen = on
        runCatching {
            choiceFile.parentFile?.mkdirs()
            choiceFile.writeText(if (on) "on\n" else "off\n")
        }.onFailure { Log.w(TAG, "cannot save the bar's mode", it) }
        if (on) scope.launch(Dispatchers.IO) { runCatching { key() }.onFailure { Log.w(TAG, "making the key failed", it) } }
    }

    /**
     * The bar's Enter while the drawer is open goes through the drawer widget's onSubmit, which asks with what was
     * typed when no app matches. [submitting] holds that text, and the activity, for the one synchronous call:
     * WidgetServices.ask sends it here only if it's the same text, during that call. Any other ask() from OWL,
     * which agents can write, never reaches the key.
     */
    fun <T> submitting(
        activity: Context,
        text: String,
        block: () -> T,
    ): T {
        armed = activity to text.trim()
        try {
            return block()
        } finally {
            armed = null
        }
    }

    private var armed: Pair<Context, String>? = null

    /** For WidgetServices.ask: sends [prompt] if it is what Jai just submitted in the bar, in Clai mode. */
    fun sendIfSubmitted(prompt: String): Boolean {
        val (activity, text) = armed ?: return false
        if (!chosen || !available || prompt.trim() != text) return false
        armed = null
        send(activity, text)
        return true
    }

    private val keyStore by lazy { KeyStore.getInstance(STORE).apply { load(null) } }

    private val registeredFile get() = File(proot.launcherConfig, "clai-bar-registered")

    /** The signing key, made on first use, and registered with mini until that has worked once. */
    private fun key(): PrivateKey {
        val key = keyStore.getKey(ALIAS, null) as? PrivateKey ?: run {
            registeredFile.delete()
            generate()
            keyStore.getKey(ALIAS, null) as PrivateKey
        }
        if (!registeredFile.isFile && register()) registeredFile.writeText("")
        return key
    }

    private fun generate() {
        fun spec(strongBox: Boolean) =
            KeyGenParameterSpec
                .Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .apply {
                    // A fresh face or fingerprint for every signature, nothing else.
                    if (Build.VERSION.SDK_INT >= 30) {
                        setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                    } else {
                        @Suppress("DEPRECATION")
                        setUserAuthenticationValidityDurationSeconds(-1)
                    }
                }.setInvalidatedByBiometricEnrollment(true)
                .setAttestationChallenge(CHALLENGE.toByteArray())
                .setIsStrongBoxBacked(strongBox)
                .build()
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE)
        try {
            gen.initialize(spec(strongBox = true))
            gen.generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            gen.initialize(spec(strongBox = false))
            gen.generateKeyPair()
        }
    }

    /** The attestation chain, leaf first, to the guest, and `clai register-key` sends it to mini. */
    private fun register(): Boolean {
        val pem =
            keyStore.getCertificateChain(ALIAS).joinToString("") { cert ->
                "-----BEGIN CERTIFICATE-----\n" + Base64.encodeToString(cert.encoded, Base64.DEFAULT) + "-----END CERTIFICATE-----\n"
            }
        val out = proot.hostFile(PEM)
        out.parentFile?.mkdirs()
        out.writeText(pem)
        // An older `clai` has no register-key: update it first (three small files from mini, over the tailnet).
        return guest("$CLI --help 2>&1 | grep -q register-key || $CLI update; $CLI register-key", "register-key")
    }

    private fun forget() = runCatching { keyStore.deleteEntry(ALIAS) }

    /** Signs [text] after Jai's face or fingerprint, then sends it; false if it can't (no biometric enrolled). */
    fun send(
        activity: Context,
        text: String,
    ): Boolean {
        val biometrics = activity.getSystemService(BiometricManager::class.java)
        val can = if (Build.VERSION.SDK_INT >= 30) biometrics.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) else BiometricManager.BIOMETRIC_SUCCESS
        if (can != BiometricManager.BIOMETRIC_SUCCESS) {
            toast(activity, activity.getString(R.string.clai_bar_no_biometric))
            return false
        }
        scope.launch {
            val signature =
                withContext(Dispatchers.IO) {
                    runCatching {
                        Signature.getInstance("SHA256withECDSA").apply {
                            try {
                                initSign(key())
                            } catch (e: KeyPermanentlyInvalidatedException) {
                                // A new fingerprint or face was enrolled: the key is gone for good; make and register another.
                                forget()
                                initSign(key())
                            }
                        }
                    }.onFailure { Log.w(TAG, "no signing key", it) }.getOrNull()
                } ?: return@launch toast(activity, activity.getString(R.string.clai_bar_failed))
            val ts = System.currentTimeMillis() / 1000
            val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
            val payload = "$CHALLENGE\n$THREAD\n$ts\n$nonce\n$text".toByteArray(Charsets.UTF_8)
            val prompt =
                BiometricPrompt
                    .Builder(activity)
                    .setTitle(activity.getString(R.string.clai_bar_prompt_title))
                    .setDescription(text.take(240))
                    .setConfirmationRequired(false)
                    .apply { if (Build.VERSION.SDK_INT >= 30) setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG) }
                    .setNegativeButton(activity.getString(android.R.string.cancel), activity.mainExecutor) { _, _ -> }
                    .build()
            prompt.authenticate(
                BiometricPrompt.CryptoObject(signature),
                CancellationSignal(),
                activity.mainExecutor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        val signed =
                            runCatching {
                                val s = checkNotNull(result.cryptoObject.signature)
                                s.update(payload)
                                Base64.encodeToString(s.sign(), Base64.NO_WRAP)
                            }.onFailure { Log.w(TAG, "signing failed", it) }.getOrNull() ?: return toast(activity, activity.getString(R.string.clai_bar_failed))
                        scope.launch(Dispatchers.IO) {
                            guest("$CLI ask --thread $THREAD --signed $ts:$nonce:$signed -- ${shellQuote(text)}", "ask")
                        }
                    }

                    override fun onAuthenticationError(
                        errorCode: Int,
                        errString: CharSequence,
                    ) {
                        if (errorCode != BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED && errorCode != BiometricPrompt.BIOMETRIC_ERROR_CANCELED) {
                            toast(activity, errString.toString())
                        }
                    }
                },
            )
        }
        return true
    }

    /** A guest command, on a background thread; an answer reaches home through `clai`'s own log, a failure a toast. */
    private fun guest(
        script: String,
        what: String,
    ): Boolean {
        val log = File.createTempFile("clai-bar", ".log", context.cacheDir)
        val (code, out) =
            try {
                val p = proot.process(script).redirectOutput(log).start()
                val code = if (p.waitFor(WAIT_MINUTES, TimeUnit.MINUTES)) p.exitValue() else -1.also { p.destroy() }
                code to log.readText()
            } catch (e: Exception) {
                -1 to (e.message ?: "")
            } finally {
                log.delete()
            }
        if (code != 0) {
            Log.w(TAG, "clai $what exited $code: ${out.takeLast(400)}")
            scope.launch { toast(context, context.getString(R.string.clai_bar_failed) + " " + out.trim().lines().lastOrNull().orEmpty()) }
        }
        return code == 0
    }

    private fun toast(
        c: Context,
        text: String,
    ) = Toast.makeText(c, text, Toast.LENGTH_LONG).show()

    companion object {
        private const val TAG = "clai-bar"
        private const val STORE = "AndroidKeyStore"
        const val ALIAS = "clai-bar"
        const val CHALLENGE = "clai-bar-v1"
        const val THREAD = "home"
        const val CLI = "/usr/local/bin/clai"
        const val PEM = "${Proot.GUEST_HOME}/.config/clai/bar-key.pem"
        private const val WAIT_MINUTES = 15L
    }
}
