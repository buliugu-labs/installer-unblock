package dev.buliugu.installerunblock;

import java.lang.reflect.Field;
import java.util.List;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * Neutralizes the MIUI/HyperOS installer fraud-block verdict inside
 * com.miui.packageinstaller.
 *
 * Layer 1: after Gson parse (com.google.gson.e;l(String,Type)), scrub
 *         CloudParams.riskType / sourceRiskType / useMiRiskyApp to null so the
 *         risk page can never gate the UI.
 * Layer 2: scrub again at every getter that hands out a CloudParams
 *         (n5.i#L, v5.e#L, ApkInfo#getCloudParams, InstallProgressParentActivity#W1, t5.g#z0).
 * Layer 3: force Virus/CloudParams/ExtraGuardVirusInfoEntity isProhibitInstalling()
 *         to false and Virus.setProhibitInstalling() to store false.
 *
 * Scope: com.miui.packageinstaller only.
 */
public class Hook implements IXposedHookLoadPackage {
    private static final String TARGET = "com.miui.packageinstaller";
    private static final String TAG = "[installer-unblock] ";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!TARGET.equals(lpparam.packageName)) {
            return;
        }
        ClassLoader cl = lpparam.classLoader;

        // Layer 1: Gson parse sinks (all obfuscated deserialization entry points)
        hookGsonAll(cl);

        // Layer 2: CloudParams getters
        hookAfter(cl, "n5.i", "L", null, false);
        hookAfter(cl, "v5.e", "L", null, false);
        hookAfter(cl, "com.miui.packageInstaller.model.ApkInfo", "getCloudParams", null, false);
        hookAfter(cl, "com.miui.packageInstaller.InstallProgressParentActivity", "W1", null, false);
        hookAfter(cl, "t5.g", "z0", null, false);

        // Layer 3: prohibit flags
        hookGetterFalse(cl, "com.miui.packageInstaller.model.Virus", "isProhibitInstalling");
        hookGetterFalse(cl, "com.miui.packageInstaller.model.CloudParams", "isProhibitInstalling");
        hookGetterFalse(cl, "com.miui.packageInstaller.model.ExtraGuardVirusInfoEntity", "isProhibitInstalling");
        hookSetterFalse(cl);

        // Layer 4: antifraud label stored on ApkInfo (q5/c reads "AntifraudLabel" bundle key)
        hookSetterForce(cl, "com.miui.packageInstaller.model.ApkInfo", "setAppAntiLabel",
                new Class<?>[]{String.class});
        hookGetterForceEmpty(cl, "com.miui.packageInstaller.model.ApkInfo", "getAppAntiLabel");

        XposedBridge.log(TAG + "hooks installed for " + TARGET);
    }

    private static void hookAfter(ClassLoader cl, String className, String methodName,
                                  Class<?>[] params, boolean scrubCollections) {
        try {
            XC_MethodHook cb = new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object r = param.getResult();
                    if (scrubCollections) {
                        scrubDeep(r);
                    } else {
                        scrubOne(r);
                    }
                }
            };
            if (params == null) {
                XposedHelpers.findAndHookMethod(className, cl, methodName, cb);
            } else {
                Object[] args = new Object[params.length + 1];
                System.arraycopy(params, 0, args, 0, params.length);
                args[params.length] = cb;
                XposedHelpers.findAndHookMethod(className, cl, methodName, args);
            }
            XposedBridge.log(TAG + "hooked " + className + "#" + methodName);
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hook failed " + className + "#" + methodName + ": " + t);
        }
    }

    // Hook every Gson deserialization entry point of the obfuscated Gson class
    // (com.google.gson.e: k/l/m/g/h/i/j) and scrub risk fields out of the result.
    private static void hookGsonAll(ClassLoader cl) {
        Class<?> typeToken = load(cl, "q4.a");
        Class<?> jsonElement = load(cl, "com.google.gson.JsonElement");
        Class<?> jsonReader = load(cl, "com.google.gson.stream.JsonReader");
        hookAfter(cl, "com.google.gson.e", "k", new Class<?>[]{String.class, Class.class}, true);
        hookAfter(cl, "com.google.gson.e", "l", new Class<?>[]{String.class, java.lang.reflect.Type.class}, true);
        if (typeToken != null) {
            hookAfter(cl, "com.google.gson.e", "m", new Class<?>[]{String.class, typeToken}, true);
        }
        if (jsonElement != null) {
            hookAfter(cl, "com.google.gson.e", "g", new Class<?>[]{jsonElement, java.lang.reflect.Type.class}, true);
            if (typeToken != null) {
                hookAfter(cl, "com.google.gson.e", "h", new Class<?>[]{jsonElement, typeToken}, true);
            }
        }
        if (jsonReader != null && typeToken != null) {
            hookAfter(cl, "com.google.gson.e", "i", new Class<?>[]{jsonReader, typeToken}, true);
            hookAfter(cl, "com.google.gson.e", "j", new Class<?>[]{java.io.Reader.class, typeToken}, true);
        }
        // TypeAdapter.fromJson / fromJsonTree bypass the Gson facade entirely
        hookAfter(cl, "com.google.gson.TypeAdapter", "fromJson", new Class<?>[]{String.class}, true);
        hookAfter(cl, "com.google.gson.TypeAdapter", "fromJson", new Class<?>[]{java.io.Reader.class}, true);
        if (jsonElement != null) {
            hookAfter(cl, "com.google.gson.TypeAdapter", "fromJsonTree", new Class<?>[]{jsonElement}, true);
        }
    }

    private static Class<?> load(ClassLoader cl, String name) {
        try {
            return cl.loadClass(name);
        } catch (Throwable t) {
            return null;
        }
    }

    private static void hookSetterForce(ClassLoader cl, String className, String methodName, Class<?>[] params) {
        try {
            Object[] args = new Object[params.length + 1];
            System.arraycopy(params, 0, args, 0, params.length);
            args[params.length] = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    for (int i = 0; i < param.args.length; i++) {
                        if (param.args[i] instanceof String) {
                            param.args[i] = "";
                        }
                    }
                }
            };
            XposedHelpers.findAndHookMethod(className, cl, methodName, args);
            XposedBridge.log(TAG + "hooked " + className + "#" + methodName + " -> empty");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hook failed " + className + "#" + methodName + ": " + t);
        }
    }

    private static void hookGetterForceEmpty(ClassLoader cl, String className, String methodName) {
        try {
            XposedHelpers.findAndHookMethod(className, cl, methodName, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    param.setResult("");
                }
            });
            XposedBridge.log(TAG + "hooked " + className + "#" + methodName + " -> empty");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hook failed " + className + "#" + methodName + ": " + t);
        }
    }

    private static volatile boolean setTextTraced = false;
    private static volatile int setTextCount = 0;

    // "\u6D89\u8BC6" = she-zha (fraud); "\u5DF2\u7981\u6B62\u5B89\u88C5" = yi-jin-zhi-an-zhuang (install forbidden)
    private static void hookSetTextTrace(ClassLoader cl) {
        try {
            XC_MethodHook cb = new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (setTextTraced) {
                                return;
                            }
                            Object arg = param.args.length > 0 ? param.args[0] : null;
                            if (arg == null) {
                                return;
                            }
                            String s = arg.toString();
                            if (setTextCount < 25) {
                                setTextCount++;
                                XposedBridge.log(TAG + "setText#" + setTextCount + ": " + s);
                            }
                            String zha = String.valueOf((char) 0x8BC8);
                            String forbid = new String(new int[]{0x5DF2, 0x7981, 0x6B62, 0x5B89, 0x88C5}, 0, 5);
                            if (!s.contains(zha) && !s.contains(forbid)) {
                                return;
                            }
                            setTextTraced = true;
                            StringBuilder sb = new StringBuilder(TAG + "setText trace: " + s + "\n");
                            StackTraceElement[] st = Thread.currentThread().getStackTrace();
                            for (int i = 2; i < st.length && i < 40; i++) {
                                sb.append("    at ").append(st[i]).append('\n');
                            }
                            XposedBridge.log(sb.toString());
                        }
                    };
            XposedBridge.hookAllMethods(Class.forName("android.widget.TextView", false, cl), "setText", cb);
            XposedBridge.log(TAG + "setText trace hooked");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "setText trace hook failed: " + t);
        }
    }

    private static volatile boolean ctorTraced = false;

    private static void hookCtorTrace(ClassLoader cl, String className, Object[] params) {
        try {
            Object[] args = new Object[params.length + 1];
            for (int i = 0; i < params.length; i++) {
                args[i] = (params[i] instanceof String) ? cl.loadClass((String) params[i]) : params[i];
            }
            args[params.length] = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (ctorTraced) {
                        return;
                    }
                    ctorTraced = true;
                    StringBuilder sb = new StringBuilder(TAG + "FullSafe ctor trace\n");
                    for (int i = 2; i <= 7 && i < param.args.length; i++) {
                        sb.append("  arg").append(i).append(": ").append(param.args[i]).append('\n');
                    }
                    StackTraceElement[] st = Thread.currentThread().getStackTrace();
                    for (int i = 2; i < st.length && i < 40; i++) {
                        sb.append("    at ").append(st[i]).append('\n');
                    }
                    XposedBridge.log(sb.toString());
                }
            };
            XposedHelpers.findAndHookMethod(className, cl, "<init>", args);
            XposedBridge.log(TAG + "ctor trace hooked on " + className);
        } catch (Throwable t) {
            XposedBridge.log(TAG + "ctor trace hook failed: " + t);
        }
    }

    private static void hookGetterFalse(ClassLoader cl, String className, String methodName) {
        try {
            XposedHelpers.findAndHookMethod(className, cl, methodName, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    param.setResult(Boolean.FALSE);
                }
            });
            XposedBridge.log(TAG + "hooked " + className + "#" + methodName + " -> false");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "hook failed " + className + "#" + methodName + ": " + t);
        }
    }

    private static void hookSetterFalse(ClassLoader cl) {
        try {
            XposedHelpers.findAndHookMethod(
                    "com.miui.packageInstaller.model.Virus", cl,
                    "setProhibitInstalling", boolean.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            param.args[0] = Boolean.FALSE;
                        }
                    });
            XposedBridge.log(TAG + "hooked Virus#setProhibitInstalling -> store false");
        } catch (Throwable t) {
            XposedBridge.log(TAG + "setter hook failed: " + t);
        }
    }

    private static void scrubDeep(Object o) {
        scrubRec(o, 0);
    }

    private static void scrubRec(Object o, int depth) {
        if (o == null || depth > 4) {
            return;
        }
        String cn = o.getClass().getName();
        if (cn.startsWith("java.") || cn.startsWith("android.") || cn.startsWith("kotlin.")) {
            return;
        }
        if (o instanceof List) {
            for (Object e : (List<?>) o) {
                scrubRec(e, depth + 1);
            }
            return;
        }
        if (o instanceof java.util.Map) {
            for (Object e : ((java.util.Map<?, ?>) o).values()) {
                scrubRec(e, depth + 1);
            }
            return;
        }
        if (o.getClass().isArray()) {
            int n = java.lang.reflect.Array.getLength(o);
            for (int i = 0; i < n && i < 64; i++) {
                Object e = java.lang.reflect.Array.get(o, i);
                if (e != null && !e.getClass().isPrimitive()) {
                    scrubRec(e, depth + 1);
                }
            }
            return;
        }
        scrubFields(o);
        for (Field f : o.getClass().getDeclaredFields()) {
            if (f.getType().isPrimitive() || f.getType() == String.class) {
                continue;
            }
            try {
                f.setAccessible(true);
                Object v = f.get(o);
                if (v != null && !cn.equals(v.getClass().getName())) {
                    scrubRec(v, depth + 1);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static final String[] SCRUB_NULL = {
            "riskType", "sourceRiskType", "useMiRiskyApp", "riskTypeExempt",
            "areaForbiddenInstall", "riskDetailTip", "securityTip",
    };
    private static final String[] SCRUB_FALSE = {
            "isProhibitInstalling", "prohibitInstalling", "installNotAllow",
    };

    private static void scrubOne(Object o) {
        scrubRec(o, 0);
    }

    private static volatile int scrubSeen = 0;

    private static void scrubFields(Object o) {
        Class<?> c = o.getClass();
        if (c.getName().equals("com.miui.packageInstaller.model.CloudParams") && scrubSeen < 6) {
            scrubSeen++;
            StringBuilder sb = new StringBuilder(TAG + "scrub saw CloudParams #");
            sb.append(scrubSeen).append(": ");
            for (String n : SCRUB_NULL) {
                try {
                    Field f = c.getDeclaredField(n);
                    f.setAccessible(true);
                    Object v = f.get(o);
                    if (v != null) {
                        sb.append(n).append("=SET ");
                    }
                } catch (Throwable ignored) {
                }
            }
            for (String n : SCRUB_FALSE) {
                try {
                    Field f = c.getDeclaredField(n);
                    f.setAccessible(true);
                    if (f.getBoolean(o)) {
                        sb.append(n).append("=TRUE ");
                    }
                } catch (Throwable ignored) {
                }
            }
            XposedBridge.log(sb.toString());
        }
        for (String name : SCRUB_NULL) {
            setField(c, o, name, null);
        }
        for (String name : SCRUB_FALSE) {
            try {
                Field f = c.getDeclaredField(name);
                f.setAccessible(true);
                if (f.getType() == boolean.class || f.getType() == Boolean.class) {
                    f.setBoolean(o, false);
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static void setField(Class<?> c, Object o, String name, Object val) {
        try {
            Field f = c.getDeclaredField(name);
            f.setAccessible(true);
            f.set(o, val);
        } catch (Throwable ignored) {
        }
    }
}