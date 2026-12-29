package io.github.xiangwang2000.dnsshield.service;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.Instrumentation;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.database.Cursor;
import android.database.DatabaseUtils;
import android.database.sqlite.SQLiteDatabase;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Log;
import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

public final class ReleaseLogcatPrivacyInstrumentation extends Instrumentation {
    private static final InetSocketAddress VPN_DNS = new InetSocketAddress("198.19.0.1", 53);
    private static final String VPN_CLIENT = "198.19.0.2";
    private static final String RESOLVER_TABLE = "dns_servers";
    private static final String[] RESOLVER_COLUMNS = {
        "id", "primaryIp", "secondaryIp", "allowPlaintextFallback", "primaryDohUrl",
        "primaryDohBootstrapIps", "secondaryDohUrl", "secondaryDohBootstrapIps", "resolverMode"
    };

    @Override
    public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        start();
    }

    @Override
    public void onStart() {
        Bundle result = new Bundle();
        result.putString("id", "ReleaseLogcatPrivacy");
        result.putString("class", getClass().getName());
        result.putString("test", "releaseLogcatOmitsDnsNamesAndExcludedPackages");
        result.putInt("numtests", 1);
        result.putInt("current", 1);
        sendStatus(1, result);
        try {
            verifyCustomResolverFailure();
            sendStatus(0, result);
        } catch (Throwable failure) {
            result.putString("stack", Log.getStackTraceString(failure));
            sendStatus(-2, result);
        } finally {
            finish(Activity.RESULT_OK, new Bundle());
        }
    }

    private void verifyCustomResolverFailure() throws IOException, InterruptedException {
        Context context = getTargetContext();
        String packageName = context.getPackageName();
        check((context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0,
            "Run this check against the minified Release APK");

        context.startActivity(new Intent()
            .setClassName(packageName, packageName + ".MainActivity")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TASK));
        check(waitUntil(10_000, () -> isTargetAppForeground(context)),
            "Release app did not reach the foreground");

        String nonce = UUID.randomUUID().toString().replace("-", "");
        String queryName = "query-" + nonce + ".example.test";
        String resolverHost = "resolver-" + nonce + ".example.test";
        String endpointPath = "/privacy-marker-" + nonce + "/dns-query";
        String excludedPackage = "test.missing.p" + nonce;
        String startMarker = "release-logcat-start-" + nonce;

        Intent service = new Intent()
            .setClassName(packageName, packageName + ".service.DnsVpnService");
        var databaseFile = context.getDatabasePath("dns_shield_database");
        check(waitUntil(10_000, databaseFile::isFile), "The app did not create its settings database");
        try (SQLiteDatabase database = SQLiteDatabase.openDatabase(
                 databaseFile.getPath(), null, SQLiteDatabase.OPEN_READWRITE);
             ServerSocket listener = new ServerSocket()) {
            check(waitUntil(10_000, () -> hasActiveResolver(database)), "No active resolver was seeded");
            ContentValues original = readActiveResolver(database);
            String[] resolverId = {original.getAsString("id")};
            original.remove("id");

            listener.bind(new InetSocketAddress("127.0.0.1", 0));
            listener.setSoTimeout(30_000);
            CountDownLatch endpointContacted = new CountDownLatch(1);
            Thread receiver = listenForDoh(listener, endpointContacted);
            try {
                ContentValues target = loopbackResolver(resolverHost, listener.getLocalPort(), endpointPath);
                check(database.update(RESOLVER_TABLE, target, "id = ?", resolverId) == 1,
                    "Could not set the test resolver");
                check(VpnService.prepare(context) == null, "The CI emulator must grant VPN consent");

                ContentValues exclusion = new ContentValues();
                exclusion.put("packageName", excludedPackage);
                exclusion.put("appName", excludedPackage);
                exclusion.put("isBypassed", 1);
                database.insertOrThrow("bypassed_apps", null, exclusion);
                Log.i("ReleaseLogcatPrivacy", startMarker);
                service.setAction(packageName + ".service.START");
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(service);
                } else {
                    context.startService(service);
                }
                ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
                check(waitUntil(20_000, () -> {
                    NetworkCapabilities capabilities =
                        connectivity.getNetworkCapabilities(connectivity.getActiveNetwork());
                    return capabilities != null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        && routesToVpnDns();
                }), "Release VPN did not route virtual DNS through the VPN interface");

                int transactionId = 0x6a31;
                byte[] response = tcpDnsQuery(queryName, transactionId);
                check(endpointContacted.await(1, TimeUnit.SECONDS), "The local DoH endpoint was not contacted");
                int responseId = ((response[0] & 0xff) << 8) | (response[1] & 0xff);
                check(responseId == transactionId, "The response did not preserve the DNS query ID");
                check((response[3] & 0x0f) == 2, "Release DoH failure must return SERVFAIL");

                String log = readAppLogcat(context.getApplicationInfo().uid).toLowerCase(Locale.ROOT);
                int markerPosition = log.indexOf(startMarker);
                check(markerPosition >= 0, "The app UID Logcat capture did not contain the start marker");
                check(log.substring(markerPosition).contains("doh request failed:"),
                    "The sanitized DoH failure diagnostic was not captured from the app");
                check(!log.contains(excludedPackage), "Release Logcat exposed an excluded package name");
                // Some Android builds accept an unknown package without throwing NameNotFoundException.
                check(log.substring(markerPosition).contains("vpn app exclusion failures:"),
                    "The VPN did not process the test exclusion");
                check(!log.contains(queryName) && !log.contains(resolverHost) && !log.contains(endpointPath),
                    "Release Logcat exposed a synthetic DNS name or resolver endpoint");
            } finally {
                try {
                    context.startService(service.setAction(packageName + ".service.STOP"));
                } finally {
                    database.update(RESOLVER_TABLE, original, "id = ?", resolverId);
                    database.delete("bypassed_apps", "packageName = ?", new String[] {excludedPackage});
                    listener.close();
                    receiver.join(1_000);
                }
            }
        }
    }

    private static boolean hasActiveResolver(SQLiteDatabase database) {
        try (Cursor table = database.rawQuery(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", new String[] {RESOLVER_TABLE}
        )) {
            if (!table.moveToFirst()) return false;
        }
        try (Cursor row = database.rawQuery("SELECT id FROM dns_servers WHERE isActive = 1 LIMIT 1", null)) {
            return row.moveToFirst();
        }
    }

    private static ContentValues readActiveResolver(SQLiteDatabase database) {
        try (Cursor cursor = database.query(
            RESOLVER_TABLE, RESOLVER_COLUMNS, "isActive = 1", null, null, null, null, "1"
        )) {
            check(cursor.moveToFirst(), "No active resolver was available for the test");
            ContentValues original = new ContentValues(RESOLVER_COLUMNS.length);
            DatabaseUtils.cursorRowToContentValues(cursor, original);
            return original;
        }
    }

    private static ContentValues loopbackResolver(String host, int port, String path) {
        ContentValues resolver = new ContentValues();
        resolver.put("primaryIp", "127.0.0.1");
        resolver.putNull("secondaryIp");
        resolver.put("allowPlaintextFallback", 0);
        resolver.put("primaryDohUrl", "https://" + host + ":" + port + path);
        resolver.put("primaryDohBootstrapIps", "127.0.0.1");
        resolver.putNull("secondaryDohUrl");
        resolver.putNull("secondaryDohBootstrapIps");
        resolver.put("resolverMode", "CONFIGURED");
        return resolver;
    }

    private static Thread listenForDoh(ServerSocket listener, CountDownLatch contacted) {
        Thread receiver = new Thread(() -> {
            try (Socket ignored = listener.accept()) {
                contacted.countDown();
            } catch (IOException ignored) {
                // The probe fails if the VPN does not contact this listener.
            }
        }, "synthetic-doh-loopback-listener");
        receiver.setDaemon(true);
        receiver.start();
        return receiver;
    }

    // TRANSPORT_VPN can appear before the UID route. UDP connect selects a source without sending data.
    private static boolean routesToVpnDns() {
        try (DatagramSocket probe = new DatagramSocket()) {
            probe.connect(VPN_DNS);
            return VPN_CLIENT.equals(probe.getLocalAddress().getHostAddress());
        } catch (SocketException unavailable) {
            return false;
        }
    }

    private static byte[] tcpDnsQuery(String domain, int transactionId) throws IOException {
        try (Socket socket = new Socket()) {
            socket.setSoTimeout(15_000);
            socket.connect(VPN_DNS, 5_000);
            check(VPN_CLIENT.equals(socket.getLocalAddress().getHostAddress()),
                "TCP selected a non-VPN source for the virtual DNS query");
            DataOutputStream output = new DataOutputStream(socket.getOutputStream());
            output.writeShort(12 + domain.length() + 2 + 4);
            output.writeShort(transactionId);
            output.writeShort(0x0100);
            output.writeShort(1);
            output.write(new byte[6]);
            for (String label : domain.split("\\.")) {
                output.writeByte(label.length());
                output.write(label.getBytes(StandardCharsets.US_ASCII));
            }
            output.writeByte(0);
            output.writeShort(1);
            output.writeShort(1);
            output.flush();

            DataInputStream input = new DataInputStream(socket.getInputStream());
            byte[] response = new byte[input.readUnsignedShort()];
            input.readFully(response);
            check(response.length >= 12, "The local resolver returned an invalid DNS response");
            return response;
        }
    }

    private String readAppLogcat(int uid) throws IOException {
        ParcelFileDescriptor log = getUiAutomation().executeShellCommand(
            "logcat --uid=" + uid + " -d -b main -v raw"
        );
        try (BufferedReader input = new BufferedReader(new InputStreamReader(
            new ParcelFileDescriptor.AutoCloseInputStream(log), StandardCharsets.UTF_8
        ))) {
            StringBuilder lines = new StringBuilder();
            String line;
            while ((line = input.readLine()) != null) {
                lines.append(line).append('\n');
            }
            return lines.toString();
        }
    }

    @SuppressWarnings("deprecation")
    private static boolean isTargetAppForeground(Context context) {
        ActivityManager manager = context.getSystemService(ActivityManager.class);
        var processes = manager.getRunningAppProcesses();
        if (processes == null) return false;
        for (ActivityManager.RunningAppProcessInfo process : processes) {
            if (context.getPackageName().equals(process.processName)
                && process.importance == ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND) {
                return true;
            }
        }
        return false;
    }

    private static boolean waitUntil(long timeoutMillis, BooleanSupplier condition) {
        long deadline = SystemClock.elapsedRealtime() + timeoutMillis;
        while (SystemClock.elapsedRealtime() < deadline) {
            if (condition.getAsBoolean()) return true;
            SystemClock.sleep(100);
        }
        return condition.getAsBoolean();
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
