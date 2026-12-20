// tolk's tr() for Java.
//
// Text a user is likely to want in their own language is marked where it
// is written, and tolk extracts what is marked:
//
//     import static tolk.tr.tr;
//     builder.setContentText(tr("Tap to return to the page."));
//     String.format(tr("%1$s files copied"), n);
//
// tr(text) and tr(text, disambiguation) are translated where the program
// shows them; tr_noop(text) is marked and kept in the source language.
// Values go in after tr, with String.format's numbered placeholders, so a
// translator can reorder them. %n in a format is a line break in Java:
// counts are not translated outside Qt yet.
//
// Until a catalogue is installed tr returns its text. `tolk compile -c
// sv.ts -o tolk_sv.java` writes one, and tolk.tr.install(tolk_sv.messages())
// shows its translations; install(null) shows the source text again.
//
// THE CONTEXT is the calling class, as tolk extract records it -- the
// package and the file's class -- read from the call stack, an inner or
// anonymous class counting as the class around it. A build that renames
// classes, as R8 and ProGuard do, must keep the names of classes that call
// tr, or their text is shown untranslated.
//
// The class name is lower case, as the code style asks of type names.

package tolk;

import java.util.Map;

public final class tr {
	private static volatile Map<String, String> installed;

	private tr() {
	}

	// A map tolk compile's messages() returns: context, text and
	// disambiguation joined by NUL, to the translation.
	public static void install(Map<String, String> messages) {
		installed = messages;
	}

	public static String tr(String text) {
		return lookup(text, "");
	}

	public static String tr(String text, String disambiguation) {
		return lookup(text, disambiguation == null ? "" : disambiguation);
	}

	public static String tr_noop(String text) {
		return text;
	}

	private static String lookup(String text, String disambiguation) {
		Map<String, String> messages = installed;
		if (messages == null || text == null)
			return text;
		String translation = messages.get(caller() + "\000" + text + "\000" + disambiguation);
		return translation != null ? translation : text;
	}

	// The first class on the stack that is not this one. A stack trace
	// rather than StackWalker, which Android does not have.
	private static String caller() {
		for (StackTraceElement e : new Throwable().getStackTrace()) {
			String name = e.getClassName();
			if (name.equals(tr.class.getName()))
				continue;
			int inner = name.indexOf('$');
			return inner < 0 ? name : name.substring(0, inner);
		}
		return "";
	}
}
