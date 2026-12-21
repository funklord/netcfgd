package se.vibes.netcfgd;

import static tolk.tr.tr;

import android.Manifest;
import android.app.Activity;
import android.app.Application;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.ConnectivityManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.provider.OpenableColumns;
import android.util.Base64;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/*
 * The app kept current from the holder's web server (project.md
 * #phone-updates). It is snurra's updater under this app's name, so a fault
 * found in one is looked for in the other.
 *
 * In an updating build alone: this file lies outside android/, and `make
 * android-update` copies it in with the provider's manifest entry. Being a
 * provider it is started by Android with the app, so nothing in netcfgd names
 * it and any other build has no trace of it.
 *
 * A minute after the start, and every six hours after, it reads
 * <url>latest.txt, written and signed by tool/update_out.py:
 *
 *   netcfgd-update 1
 *   package se.vibes.netcfgd
 *   versionCode 91001
 *   version 0.91-001
 *   apk netcfgd-91001-arm64-v8a.apk
 *   size 84479364
 *   sha256 <64 hex>
 *   signature <base64: ECDSA P-256 with SHA-256, of every byte before it>
 *
 * Nothing in it is believed before the signature is verified by the key the
 * build carries. What is fetched is then read as Android would read it, and
 * offered only where it is this app, newer, and signed as this one is.
 * Android's own check does not see to that: an APK of another name it offers
 * as a new app, under our notification.
 */
public final class netcfgd_update extends ContentProvider {
	private static final String TAG = "netcfgd.update";
	private static final String CHANNEL = "updates";
	private static final int NOTICE = 7105;
	private static final String APK = "netcfgd.apk";
	private static final String APK_TYPE = "application/vnd.android.package-archive";
	private static final long FIRST_MS = 60L * 1000, EVERY_MS = 6L * 60 * 60 * 1000, AGAIN_MS = 15L * 60 * 1000, NAP_MS = 60L * 1000;
	private static final long MOST_BYTES = 512L * 1024 * 1024;
	private static final int MOST_OFFER = 4096;

	private volatile Activity shown = null;   /* in sight, or none */
	private volatile String ready = null;     /* the version waiting to be installed */
	private boolean asked = false;

	@Override
	public boolean onCreate() {
		final Context context = getContext();
		final String url = setting("url"), key = setting("key");
		if (url == null || key == null) {
			Log.w(TAG, "no address or no key built in; no updates are looked for");
			return true;
		}
		if (context instanceof Application) ((Application)context).registerActivityLifecycleCallbacks(new watch());
		else Log.w(TAG, "started without its application: told of updates only where notices are allowed already");
		final Thread checker = new Thread(() -> run(context, url, key), "netcfgd-update");
		checker.setDaemon(true);
		checker.start();
		return true;
	}

	private String setting(String name) {
		try {
			final Bundle meta = getContext().getPackageManager().getApplicationInfo(getContext().getPackageName(), PackageManager.GET_META_DATA).metaData;
			final String value = meta == null ? null : meta.getString("se.vibes.netcfgd.update_" + name);
			return value == null || value.isEmpty() ? null : value;
		} catch (PackageManager.NameNotFoundException none) {
			return null;
		}
	}

	/* Six hours by the clock that counts sleep: Thread.sleep stands still
	 * while the phone sleeps, and six came round in eleven (beerssh). Fifteen
	 * minutes where the server gave no offer: Android 16 cuts the network of an
	 * app that has left the screen, so one opened for less than a minute failed
	 * its first look. A download that fails is tens of megabytes, and waits. */
	private void run(Context context, String url, String key) {
		long due = SystemClock.elapsedRealtime() + FIRST_MS;
		for (;;) {
			try {
				for (long left; (left = due - SystemClock.elapsedRealtime()) > 0;) Thread.sleep(Math.min(left, NAP_MS));
			} catch (InterruptedException stopped) {
				return;
			}
			due = SystemClock.elapsedRealtime() + EVERY_MS;
			try {
				if (!check(context, url, key)) due = SystemClock.elapsedRealtime() + AGAIN_MS;
			} catch (IOException | GeneralSecurityException | PackageManager.NameNotFoundException | RuntimeException why) {
				Log.i(TAG, "no update from " + url + ": " + why + "; looked for again in six hours");
			}
		}
	}

	/* False where the server gave no offer, to be asked again sooner. */
	@SuppressWarnings("deprecation")   /* signingInfo is empty for a file on Android 9 to 12 */
	private boolean check(Context context, String url, String key) throws IOException, GeneralSecurityException, PackageManager.NameNotFoundException {
		final byte[] said;
		try {
			said = fetch(new URL(url + "latest.txt"));
		} catch (IOException why) {
			Log.i(TAG, "no answer from " + url + ": " + why + "; asked again in 15 minutes");
			return false;
		}
		final offer offered = offer.read(said, key, context.getPackageName());
		final PackageInfo own = context.getPackageManager().getPackageInfo(context.getPackageName(), PackageManager.GET_SIGNATURES);
		final File apk = new File(folder(context), APK), part = new File(folder(context), APK + ".part");
		part.delete();
		if (offered.code <= code(own)) {
			Log.i(TAG, "version " + offered.version + " is offered and " + own.versionName + " installed: nothing newer");
			apk.delete();
			ready = null;
			context.getSystemService(NotificationManager.class).cancel(NOTICE);
			return true;
		}
		if (apk.length() != offered.size || !digest(apk).equals(offered.sha256)) {
			apk.delete();
			final ConnectivityManager network = context.getSystemService(ConnectivityManager.class);
			if (network != null && network.isActiveNetworkMetered()) {
				Log.i(TAG, "version " + offered.version + " waits for a network that is not metered");
				return true;
			}
			if (!folder(context).isDirectory() && !folder(context).mkdirs()) throw new IOException("cannot make " + folder(context));
			try {
				download(new URL(url + offered.apk), part, offered.size);
				if (!digest(part).equals(offered.sha256)) throw new IOException(offered.apk + " is not the file latest.txt describes");
				if (!part.renameTo(apk)) throw new IOException("cannot move " + part + " to " + apk);
			} finally {
				part.delete();
			}
		}
		final String wrong = wrong(context, apk, own, offered);
		if (wrong != null) {
			apk.delete();
			Log.w(TAG, offered.apk + " is not offered, and deleted: " + wrong);
			return true;
		}
		Log.i(TAG, "version " + offered.version + " is here and checked");
		ready = offered.version;
		final Activity now = shown;
		if (now != null) now.runOnUiThread(() -> tell(now));
		else tell(context);
		return true;
	}

	/* Why an APK is not this app's update, or null. */
	@SuppressWarnings("deprecation")
	private static String wrong(Context context, File apk, PackageInfo own, offer offered) {
		final PackageInfo got = context.getPackageManager().getPackageArchiveInfo(apk.getPath(), PackageManager.GET_SIGNATURES);
		if (got == null) return "Android cannot read it, or its signature";
		if (!own.packageName.equals(got.packageName)) return "it is " + got.packageName + ", another app";
		if (code(got) != offered.code) return "it is version code " + code(got) + " where " + offered.code + " was said";
		if (code(got) <= code(own)) return "it is no newer than the one installed";
		if (got.signatures == null || got.signatures.length == 0) return "it is not signed";
		final Set<Signature> theirs = new HashSet<>(Arrays.asList(got.signatures)), ours = new HashSet<>(Arrays.asList(own.signatures));
		return theirs.equals(ours) ? null : "it is signed with another key than this app";
	}

	@SuppressWarnings("deprecation")
	private static long code(PackageInfo of) {
		return Build.VERSION.SDK_INT >= 28 ? of.getLongVersionCode() : of.versionCode;
	}

	private static File folder(Context context) {
		return new File(context.getFilesDir(), "update");
	}

	private static HttpURLConnection open(URL url) throws IOException {
		final HttpURLConnection made = (HttpURLConnection)url.openConnection();
		made.setConnectTimeout(20000);
		made.setReadTimeout(60000);
		made.setUseCaches(false);
		made.setRequestProperty("User-Agent", "netcfgd-update");
		final int status = made.getResponseCode();
		if (status != HttpURLConnection.HTTP_OK) {
			made.disconnect();
			throw new IOException(url + " answered " + status);
		}
		return made;
	}

	private static byte[] fetch(URL url) throws IOException {
		final HttpURLConnection from = open(url);
		try (InputStream in = from.getInputStream()) {
			final ByteArrayOutputStream all = new ByteArrayOutputStream();
			final byte[] piece = new byte[1024];
			for (int got; (got = in.read(piece)) > 0;) {
				all.write(piece, 0, got);
				if (all.size() > MOST_OFFER) throw new IOException(url + " is too long");
			}
			return all.toByteArray();
		} finally {
			from.disconnect();
		}
	}

	private static void download(URL url, File to, long size) throws IOException {
		final HttpURLConnection from = open(url);
		try (InputStream in = from.getInputStream(); FileOutputStream out = new FileOutputStream(to)) {
			final byte[] piece = new byte[65536];
			long all = 0;
			for (int got; (got = in.read(piece)) > 0;) {
				all += got;
				if (all > size) throw new IOException(url + " is longer than latest.txt says");
				out.write(piece, 0, got);
			}
			if (all != size) throw new IOException(url + " ended after " + all + " of " + size + " bytes");
		} finally {
			from.disconnect();
		}
	}

	private static String digest(File of) throws IOException, GeneralSecurityException {
		final MessageDigest made = MessageDigest.getInstance("SHA-256");
		try (InputStream in = new FileInputStream(of)) {
			final byte[] piece = new byte[65536];
			for (int got; (got = in.read(piece)) > 0;) made.update(piece, 0, got);
		}
		final StringBuilder text = new StringBuilder();
		for (byte one : made.digest()) text.append(String.format("%02x", one & 0xff));
		return text.toString();
	}

	/* The notice, whose tap opens Android's installer; where notices are not
	 * allowed yet, that is asked once a start, with the app in sight. */
	private void tell(Context context) {
		final String version = ready;
		if (version == null) return;
		if (Build.VERSION.SDK_INT >= 33 && context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
			if (context instanceof Activity && !asked) {
				asked = true;
				Log.i(TAG, "version " + version + " waits for notices to be allowed; asking");
				((Activity)context).requestPermissions(new String[] { Manifest.permission.POST_NOTIFICATIONS }, NOTICE);
			} else Log.i(TAG, "version " + version + " is not told of: notices are not allowed");
			return;
		}
		final NotificationManager notices = context.getSystemService(NotificationManager.class);
		notices.createNotificationChannel(new NotificationChannel(CHANNEL, tr("Updates"), NotificationManager.IMPORTANCE_DEFAULT));
		final Intent install = new Intent(Intent.ACTION_VIEW)
			.setDataAndType(Uri.parse("content://se.vibes.netcfgd.update/" + APK), APK_TYPE)
			/* A task of its own and a fresh one: the last update's "App installed" left open
			 * came back in its place and installed nothing (bbq-predictor, API 36). */
			.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK
			          | Intent.FLAG_ACTIVITY_CLEAR_TASK);
		/* Kept after a tap: an installer closed by mistake would leave
		 * nothing to tap for six hours. */
		notices.notify(NOTICE, new Notification.Builder(context, CHANNEL)
			.setSmallIcon(android.R.drawable.stat_sys_download_done)
			.setContentTitle(String.format(tr("netcfgd %1$s is ready"), version))
			.setContentText(tr("Tap to install the update."))
			.setContentIntent(PendingIntent.getActivity(context, 0, install, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT))
			.setOnlyAlertOnce(true)
			.build());
	}

	private final class watch implements Application.ActivityLifecycleCallbacks {
		@Override public void onActivityResumed(Activity activity) {
			shown = activity;
			tell(activity);
		}
		@Override public void onActivityPaused(Activity activity) {
			if (shown == activity) shown = null;
		}
		@Override public void onActivityCreated(Activity activity, Bundle state) {}
		@Override public void onActivityStarted(Activity activity) {}
		@Override public void onActivityStopped(Activity activity) {}
		@Override public void onActivitySaveInstanceState(Activity activity, Bundle state) {}
		@Override public void onActivityDestroyed(Activity activity) {}
	}

	/* latest.txt, believed only whole and signed. */
	private static final class offer {
		long code = 0, size = 0;
		String of = "", version = "", apk = "", sha256 = "";

		static offer read(byte[] all, String key, String own) throws IOException, GeneralSecurityException {
			final String text = new String(all, StandardCharsets.ISO_8859_1), mark = "\nsignature ";
			final int at = text.lastIndexOf(mark);
			if (at < 0) throw new IOException("latest.txt is not signed");
			final java.security.Signature check = java.security.Signature.getInstance("SHA256withECDSA");
			check.initVerify(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Base64.decode(key, Base64.DEFAULT))));
			check.update(all, 0, at + 1);
			if (!check.verify(Base64.decode(text.substring(at + mark.length()).trim(), Base64.DEFAULT))) throw new IOException("latest.txt is not signed by the publishing key");
			final String[] lines = text.substring(0, at).split("\n");
			if (!lines[0].equals("netcfgd-update 1")) throw new IOException("latest.txt is of a kind this version does not read: " + lines[0]);
			final offer made = new offer();
			for (String line : lines) {
				final int gap = line.indexOf(' ');
				final String value = line.substring(gap + 1);
				switch (line.substring(0, Math.max(0, gap))) {
				case "package": made.of = value; break;
				case "versionCode": made.code = Long.parseLong(value); break;
				case "version": made.version = value; break;
				case "apk": made.apk = value; break;
				case "size": made.size = Long.parseLong(value); break;
				case "sha256": made.sha256 = value; break;
				default: break;
				}
			}
			if (!made.of.equals(own)) throw new IOException("latest.txt is for " + made.of + ", another app");
			/* A name in the same folder, never a path or another host. */
			if (made.code <= 0 || made.size <= 0 || made.size > MOST_BYTES || made.version.isEmpty() || !made.apk.matches("[A-Za-z0-9_-][A-Za-z0-9._-]*") || !made.sha256.matches("[0-9a-f]{64}"))
				throw new IOException("latest.txt lacks something, or says it wrongly");
			return made;
		}
	}

	/* The one file, read by Android's installer by the leave each tap gives. */
	private static boolean ours(Uri uri) {
		return ("/" + APK).equals(uri.getPath());
	}

	@Override
	public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
		if (!ours(uri) || !"r".equals(mode)) throw new FileNotFoundException(uri.toString());
		return ParcelFileDescriptor.open(new File(folder(getContext()), APK), ParcelFileDescriptor.MODE_READ_ONLY);
	}

	@Override
	public String getType(Uri uri) {
		return ours(uri) ? APK_TYPE : null;
	}

	@Override
	public Cursor query(Uri uri, String[] columns, String where, String[] with, String order) {
		if (!ours(uri)) return null;
		final MatrixCursor row = new MatrixCursor(new String[] { OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE });
		row.addRow(new Object[] { APK, new File(folder(getContext()), APK).length() });
		return row;
	}

	@Override public Uri insert(Uri uri, ContentValues values) { return null; }
	@Override public int delete(Uri uri, String where, String[] with) { return 0; }
	@Override public int update(Uri uri, ContentValues values, String where, String[] with) { return 0; }
}
