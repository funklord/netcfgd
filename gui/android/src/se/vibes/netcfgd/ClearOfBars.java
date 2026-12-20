package se.vibes.netcfgd;

import android.app.Activity;
import android.content.Context;
import android.graphics.Insets;
import android.os.Build;
import android.view.View;
import android.view.WindowInsets;

/*
 * How far Android's bars lie over what Qt draws (project.md 10.991), for
 * gui/src/phone/bars.cpp to keep the windows' contents clear of.
 *
 * Android 15 hands an app targeting it the whole screen, and Android 16
 * no longer lets it decline: the status bar, the title bar and the gesture
 * bar are drawn over the app's own views. Qt lays its windows over the
 * whole of them, so on a hull phone (android:36) the window's toolbar --
 * which machine, Refresh, Apply -- lay under the title bar, out of reach.
 * Qt's safe area cannot help: it is the display cutout alone, as
 * fuzzypickles found on a Fold (its project.md sec 26).
 *
 * Measured as an overlap with the view Qt draws in rather than assumed,
 * because an older Android insets the window itself, and then nothing lies
 * over it. Kept up to date by a listener on Android's thread and read from
 * Qt's, which must not wait for Android's (qtkit_back.java says why). The
 * keyboard is one of them while it is up.
 */
public final class ClearOfBars {

	/* Left, top, right, bottom, in physical pixels. */
	private static volatile int[] over = new int[4];

	private ClearOfBars() {
	}

	public static int[] over() {
		return over.clone();
	}

	/* Measured again, as when the keyboard has come or gone, which moves no
	 * layout of Android's. Nothing before `keep`. */
	private static volatile Runnable look;

	public static void again() {
		final Runnable now = look;

		if (now != null) {
			now.run();
		}
	}

	public static void keep(Context context) {
		if (!(context instanceof Activity) || Build.VERSION.SDK_INT < 30) {
			return;
		}

		final Activity activity = (Activity) context;
		activity.runOnUiThread(() -> {
			final View decor = activity.getWindow().getDecorView();
			final View content = activity.findViewById(android.R.id.content);

			if (content == null) {
				return;
			}
			decor.addOnLayoutChangeListener((view, left, top, right, bottom,
			        was_left, was_top, was_right, was_bottom) -> measure(activity, decor, content));
			measure(activity, decor, content);
			look = () -> activity.runOnUiThread(() -> measure(activity, decor, content));
		});
	}

	private static void measure(Activity activity, View decor, View content) {
		final WindowInsets insets = decor.getRootWindowInsets();

		if (insets == null) {
			return;
		}
		final Insets bars = insets.getInsets(
		        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout()
		                | WindowInsets.Type.ime());
		final int[] at = new int[2];

		content.getLocationOnScreen(at);
		/* Where the bars at the top end: the status bar, or the title bar
		 * Android draws under it, whose container reaches up behind it. */
		int top_end = bars.top;
		final int title_id = activity.getResources().getIdentifier("action_bar_container", "id", "android");
		final View title = title_id != 0 ? decor.findViewById(title_id) : null;

		if (title != null && title.getVisibility() == View.VISIBLE) {
			final int[] title_at = new int[2];

			title.getLocationOnScreen(title_at);
			top_end = Math.max(top_end, title_at[1] + title.getHeight());
		}
		over = new int[] {
			Math.max(0, bars.left - at[0]),
			Math.max(0, top_end - at[1]),
			Math.max(0, at[0] + content.getWidth() - (decor.getWidth() - bars.right)),
			Math.max(0, at[1] + content.getHeight() - (decor.getHeight() - bars.bottom)),
		};
	}
}
