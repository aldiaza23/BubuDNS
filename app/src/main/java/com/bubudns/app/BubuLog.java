package com.bubudns.app;

import android.content.Context;
import android.os.Build;
import android.os.Environment;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Pencatatan DNS asynchronous dengan antrean terbatas dan penyimpanan internal.
 * Salinan ke Documents bersifat opsional dan tidak memengaruhi log utama.
 */
public class BubuLog {

    private static final String FOLDER_NAME = "BubuDNS";
    private static final String LOG_FOLDER_NAME = "Logs";
    private static final String FILE_PREFIX = "BubuDNS_Log_";
    private static final String FILE_EXTENSION = ".txt";
    private static final int MAX_QUEUE_SIZE = 2000;
    private static final int BATCH_SIZE = 100;
    private static final long MAX_FILE_SIZE = 5L * 1024L * 1024L;
    private static final int MAX_ROTATED_FILES = 3;

    private final Context appContext;
    private final ArrayBlockingQueue<String> queue =
            new ArrayBlockingQueue<>(MAX_QUEUE_SIZE);
    private final AtomicBoolean drainScheduled = new AtomicBoolean(false);
    private final AtomicLong droppedEntries = new AtomicLong(0);
    private final ThreadPoolExecutor executor;
    private volatile boolean accepting = true;
    private volatile String lastError = null;

    public BubuLog(Context context) {
        if (context == null) {
            throw new IllegalArgumentException("Context tidak boleh null");
        }
        appContext = context.getApplicationContext();
        executor = new ThreadPoolExecutor(
                1, 1, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(1),
                runnable -> {
                    Thread thread = new Thread(runnable, "BubuLog-Writer");
                    thread.setDaemon(true);
                    thread.setPriority(Thread.NORM_PRIORITY - 1);
                    return thread;
                }
        );
    }

    /** Penyimpanan utama selalu berada di direktori internal aplikasi. */
    public File getLogDirectory() {
        return new File(
                new File(appContext.getFilesDir(), FOLDER_NAME),
                LOG_FOLDER_NAME
        );
    }

    /** Status akses untuk salinan opsional di penyimpanan bersama. */
    public boolean hasStorageAccess() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            return Environment.isExternalStorageManager();
        }
        return Environment.MEDIA_MOUNTED.equals(
                Environment.getExternalStorageState()
        );
    }

    private File getExternalLogDirectory() {
        File documents = Environment.getExternalStoragePublicDirectory(
                Environment.DIRECTORY_DOCUMENTS
        );
        return new File(new File(documents, FOLDER_NAME), LOG_FOLDER_NAME);
    }

    /** Mencatat aktivitas DNS tanpa melakukan I/O pada thread pemroses DNS. */
    public synchronized void log(String domain, String status) {
        if (!accepting || domain == null || status == null) return;

        String safeDomain = cleanText(domain);
        String safeStatus = cleanText(status);
        if (safeDomain.isEmpty() || safeStatus.isEmpty()) return;

        String time = new SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
                .format(new Date());
        String date = new SimpleDateFormat("yyyy-MM-dd", Locale.US)
                .format(new Date());
        String line = time + " | " + safeDomain + " | " + safeStatus;

        // Simpan tanggal pada antrean agar nama file konsisten saat antrean tertunda.
        line = date + "\t" + line;
        if (!queue.offer(line)) {
            droppedEntries.incrementAndGet();
            return;
        }
        scheduleDrain();
    }

    private synchronized void scheduleDrain() {
        if (!accepting && queue.isEmpty()) return;
        if (!drainScheduled.compareAndSet(false, true)) return;
        try {
            executor.execute(this::drainQueue);
        } catch (RejectedExecutionException e) {
            drainScheduled.set(false);
            lastError = "Antrean penulisan log tidak dapat dijadwalkan.";
        }
    }

    private void drainQueue() {
        while (true) {
            List<String> batch = new ArrayList<>(BATCH_SIZE + 1);
            queue.drainTo(batch, BATCH_SIZE);

            long dropped = droppedEntries.getAndSet(0);
            if (dropped > 0) {
                String date = new SimpleDateFormat("yyyy-MM-dd", Locale.US)
                        .format(new Date());
                String time = new SimpleDateFormat("HH:mm:ss.SSS", Locale.US)
                        .format(new Date());
                batch.add(0, date + "\t" + time + " | BUBUDNS | LOG_DROPPED=" + dropped);
            }

            if (!batch.isEmpty()) writeBatch(batch);

            if (queue.isEmpty()) {
                drainScheduled.set(false);
                if (queue.isEmpty() || !drainScheduled.compareAndSet(false, true)) {
                    return;
                }
            }
        }
    }

    private void writeBatch(List<String> batch) {
        lastError = null;
        try {
            writeBatchToDirectory(getLogDirectory(), batch);
        } catch (IOException | SecurityException e) {
            lastError = "Gagal menyimpan log internal: " + safeMessage(e);
            return;
        }

        // Mirror opsional: kegagalan penyimpanan bersama tidak mematikan log utama.
        if (hasStorageAccess()) {
            try {
                writeBatchToDirectory(getExternalLogDirectory(), batch);
            } catch (IOException | SecurityException ignored) {
                // Log internal tetap menjadi sumber utama.
            }
        }
    }

    private void writeBatchToDirectory(File directory, List<String> batch)
            throws IOException {
        if (!directory.exists() && !directory.mkdirs() && !directory.isDirectory()) {
            throw new IOException("Gagal membuat folder " + directory.getAbsolutePath());
        }

        int index = 0;
        while (index < batch.size()) {
            String entry = batch.get(index++);
            int separator = entry.indexOf('\t');
            String date = separator > 0 ? entry.substring(0, separator) : "unknown";
            List<String> lines = new ArrayList<>();
            lines.add(separator > 0 ? entry.substring(separator + 1) : entry);

            while (index < batch.size()) {
                String next = batch.get(index);
                int nextSeparator = next.indexOf('\t');
                String nextDate = nextSeparator > 0
                        ? next.substring(0, nextSeparator) : "unknown";
                if (!date.equals(nextDate)) break;
                lines.add(nextSeparator > 0
                        ? next.substring(nextSeparator + 1) : next);
                index++;
            }
            appendBatch(directory, date, lines);
        }
    }

    private void appendBatch(File directory, String date, List<String> lines)
            throws IOException {
        File file = new File(directory, FILE_PREFIX + date + FILE_EXTENSION);
        long requiredBytes = 0;
        for (String line : lines) {
            requiredBytes += line.getBytes(StandardCharsets.UTF_8).length + 1L;
        }
        if (file.exists() && file.length() + requiredBytes > MAX_FILE_SIZE
                && !rotateFiles(directory, date)) {
            // Jangan buang batch baru hanya karena arsip lama gagal dipindahkan.
            lastError = "Rotasi file log gagal; catatan tetap ditambahkan ke file aktif.";
        }

        boolean newFile = !file.exists() || file.length() == 0;
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(file, true), StandardCharsets.UTF_8))) {
            if (newFile) {
                writer.write("=== BUBUDNS ACTIVITY LOG | " + date + " ===");
                writer.newLine();
            }
            for (String line : lines) {
                writer.write(line);
                writer.newLine();
            }
        }
    }

    private boolean rotateFiles(File directory, String date) {
        File oldest = new File(directory, FILE_PREFIX + date + "."
                + MAX_ROTATED_FILES + FILE_EXTENSION);
        if (oldest.exists() && !oldest.delete() && oldest.exists()) return false;

        for (int index = MAX_ROTATED_FILES - 1; index >= 1; index--) {
            File source = new File(directory, FILE_PREFIX + date + "."
                    + index + FILE_EXTENSION);
            File target = new File(directory, FILE_PREFIX + date + "."
                    + (index + 1) + FILE_EXTENSION);
            if (source.exists() && !source.renameTo(target)) return false;
        }

        File active = new File(directory, FILE_PREFIX + date + FILE_EXTENSION);
        File first = new File(directory, FILE_PREFIX + date + ".1" + FILE_EXTENSION);
        return !active.exists() || active.renameTo(first);
    }

    private String cleanText(String value) {
        return value.replace('\n', ' ').replace('\r', ' ').replace('|', '/')
                .trim();
    }

    private String safeMessage(Exception exception) {
        String message = exception.getMessage();
        return message == null ? exception.getClass().getSimpleName() : message;
    }

    public String getLastError() {
        return lastError;
    }

    /** Menghentikan penerimaan baru dan menguras antrean sebelum executor ditutup. */
    public synchronized void shutdown() {
        accepting = false;
        if (!queue.isEmpty()) scheduleDrain();
        executor.shutdown();
    }
}
