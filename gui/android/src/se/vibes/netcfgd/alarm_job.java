package se.vibes.netcfgd;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.util.Log;

import org.qtproject.qt.android.qt_in_job;

/*
 * The estate's alarms looked for while the app is shut (project.md 10.1169).
 *
 * The job runs the app's own main() with --alarm-job, from the manifest, in a
 * process of its own, since Qt can be started once in one: it starts the phone's
 * node, waits for what the other machines have to say, and shows what is new. A
 * job and not a service, which Android 12 refuses to start from behind; it needs
 * no notification of its own. After bbq-predictor's FetchJobService, whose sec 17
 * has what was tried.
 */
public class alarm_job extends JobService {
	private static final String TAG = "netcfgd.alarms";
	private static final int ID = 1;
	/* Android's own floor for one that comes back. */
	private static final long PERIOD_MS = 15L * 60L * 1000L;

	private static alarm_job running;
	private static JobParameters running_job;

	private boolean qt_started;

	@Override
	public boolean onStartJob(JobParameters parameters) {
		running = this;
		running_job = parameters;
		qt_started = qt_in_job.start(this);
		Log.i(TAG, qt_started ? "looking for alarms" : "Qt did not start, so no alarm is looked for");
		if (!qt_started) {
			running = null;
			running_job = null;
		}
		return qt_started;
	}

	@Override
	public boolean onStopJob(JobParameters parameters) {
		Log.w(TAG, "stopped by Android before it was done; the next look is the next period's");
		return false;
	}

	/* With the process, as Qt cannot be started in it again. Killed and not
	 * exited: nothing is owed to a destructor, and exit() ran them under
	 * Android's live threads. */
	@Override
	public void onDestroy() {
		super.onDestroy();
		if (qt_started) {
			Process.killProcess(Process.myPid());
		}
	}

	/* From main(), on Qt's thread. */
	public static void done() {
		new Handler(Looper.getMainLooper()).post(() -> {
			if (running != null && running_job != null) {
				running.jobFinished(running_job, false);
			}
			running = null;
			running_job = null;
		});
	}

	/* From the app, each time it is opened. One that is there already is left as
	 * it is: scheduling it again would stop one that runs. */
	public static void schedule(Context context, boolean wanted) {
		final JobScheduler scheduler = context.getSystemService(JobScheduler.class);

		if (scheduler == null) {
			return;
		}
		if (!wanted) {
			scheduler.cancel(ID);
			return;
		}
		if (scheduler.getPendingJob(ID) != null) {
			return;
		}
		final int answer = scheduler.schedule(
		        new JobInfo.Builder(ID, new ComponentName(context, alarm_job.class))
		                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
		                .setPeriodic(PERIOD_MS)
		                .setPersisted(true)
		                .build());
		Log.i(TAG, answer == JobScheduler.RESULT_SUCCESS ? "a look every 15 minutes is asked for"
		                                                 : "Android refused the look every 15 minutes");
	}
}
