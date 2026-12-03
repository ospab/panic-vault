package org.ospab.panicvault

import android.content.Context
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.security.SecureRandom
import java.util.concurrent.TimeUnit

/**
 * Таймер бездействия на Android: раз в час (и после перезагрузки) система запускает эту
 * задачу, даже если приложение не открывали. Rust-часть пишет в dataDir/deadman.json срок и
 * пути заголовков; если срок вышел, заголовки перезаписываются случайными байтами и удаляются.
 */
class DeadmanWorker(ctx: Context, params: WorkerParameters) : Worker(ctx, params) {
  override fun doWork(): Result {
    val f = File(applicationContext.dataDir, "deadman.json")
    if (!f.exists()) return Result.success()
    val json = try { JSONObject(f.readText()) } catch (e: Exception) { return Result.success() }
    val deadline = json.optLong("deadline", 0L)
    if (deadline <= 0L || System.currentTimeMillis() / 1000L < deadline) return Result.success()
    val headers = json.optJSONArray("headers")
    val rnd = SecureRandom()
    if (headers != null) {
      for (i in 0 until headers.length()) burn(File(headers.optString(i)), rnd)
    }
    f.delete()
    return Result.success()
  }

  private fun burn(file: File, rnd: SecureRandom) {
    try {
      if (!file.isFile) return
      val junk = ByteArray(file.length().toInt().coerceIn(512, 1 shl 20))
      rnd.nextBytes(junk)
      RandomAccessFile(file, "rws").use { it.write(junk) }
      file.delete()
    } catch (_: Exception) {
    }
  }

  companion object {
    fun schedule(ctx: Context) {
      val req = PeriodicWorkRequestBuilder<DeadmanWorker>(1, TimeUnit.HOURS).build()
      WorkManager.getInstance(ctx)
        .enqueueUniquePeriodicWork("panicvault-deadman", ExistingPeriodicWorkPolicy.KEEP, req)
    }
  }
}
