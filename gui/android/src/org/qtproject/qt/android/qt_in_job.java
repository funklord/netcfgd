package org.qtproject.qt.android;

import android.app.Service;
import android.util.Log;

/*
 * Qt started inside a job. In Qt's package because what it calls is private to
 * it: QtServiceBase, the only caller, is a Service, and a job is one already. Its
 * onCreate, as bbq-predictor has it (BbqJobLoader, its sec 17.7); a Qt that
 * renames any of it fails to compile here.
 */
public final class qt_in_job {
	private qt_in_job() {
	}

	/* True once main() is on its way, on Qt's own thread. */
	public static boolean start(Service service) {
		if (QtNative.getStateDetails().isStarted) {
			Log.w(QtNative.QtTAG, "qt_in_job: Qt is already running in this process");
			return false;
		}
		QtNative.setService(service);
		try {
			final QtServiceLoader loader = QtServiceLoader.getServiceLoader(service);

			if (loader.loadQtLibraries() == QtLoader.LoadingResult.Succeeded) {
				QtNative.startApplication(loader.getApplicationParameters(), loader.getMainLibraryPath());
				QtNative.setApplicationState(QtNative.ApplicationState.ApplicationHidden);
				return true;
			}
			Log.w(QtNative.QtTAG, "qt_in_job: Qt's libraries did not load");
		} catch (IllegalArgumentException failed) {
			Log.w(QtNative.QtTAG, "qt_in_job: " + failed.getMessage());
		}
		return false;
	}
}
