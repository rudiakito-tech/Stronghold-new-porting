package org.stronghold.port;

import android.accounts.Account;
import android.accounts.AccountManager;
import android.accounts.AccountManagerCallback;
import android.accounts.AccountManagerFuture;
import android.accounts.AuthenticatorException;
import android.accounts.OperationCanceledException;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Google account authentication exchanged for a Firebase Authentication session. */
final class FirebaseGoogleAuth {
    private static final String TAG = "FirebaseGoogleAuth";
    private static final String PREFS = "firebase-auth";
    private static final String KEY_ALIAS = "stronghold.firebase.refresh";
    private static final String GOOGLE_ACCOUNT = "com.google";

    interface Callback {
        void complete(String displayName, String email, Exception failure);
    }

    private FirebaseGoogleAuth() {}

    static Intent accountPicker() {
        return AccountManager.newChooseAccountIntent(null, null, new String[] {GOOGLE_ACCOUNT},
                false, null, null, null, null);
    }

    static boolean signedIn(Context context) {
        String name = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("name", "");
        if (name.isEmpty()) return false;
        try {
            return !decrypt(context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                    .getString("refreshToken", "")).isEmpty();
        } catch (GeneralSecurityException | IOException failure) {
            Log.w(TAG, "Stored Firebase session is unavailable", failure);
            signOut(context);
            return false;
        }
    }

    static String displayName(Context context) {
        return signedIn(context)
                ? context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("name", "") : "";
    }

    static String email(Context context) {
        return signedIn(context)
                ? context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("email", "") : "";
    }

    static void signOut(Context context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().commit();
        try {
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            store.deleteEntry(KEY_ALIAS);
        } catch (GeneralSecurityException | IOException failure) {
            Log.e(TAG, "Could not remove the Firebase session key", failure);
        }
    }

    static void authenticate(Activity activity, Intent result, Callback callback) {
        String accountName = result == null ? null : result.getStringExtra(AccountManager.KEY_ACCOUNT_NAME);
        if (accountName == null || accountName.isEmpty()) {
            callback.complete(null, null, new IOException("No Google account was selected."));
            return;
        }
        Account account = new Account(accountName, GOOGLE_ACCOUNT);
        AccountManager.get(activity).getAuthToken(account,
                "oauth2:https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email",
                null, activity,
                future -> getGoogleToken(activity, future, callback),
                new Handler(Looper.getMainLooper()));
    }

    private static void getGoogleToken(Context context, AccountManagerFuture<Bundle> future, Callback callback) {
        try {
            Bundle result = future.getResult();
            String accessToken = result.getString(AccountManager.KEY_AUTHTOKEN);
            if (accessToken == null || accessToken.isEmpty())
                throw new IOException("Google did not return an access token.");
            new Thread(() -> {
                try {
                    JSONObject user = exchangeForFirebase(context, accessToken);
                    String name = user.optString("displayName", "").trim();
                    String email = user.optString("email", "").trim();
                    String refreshToken = user.optString("refreshToken", "");
                    if (name.isEmpty()) throw new IOException("The Google account has no display name.");
                    if (refreshToken.isEmpty()) throw new IOException("Firebase did not return a refresh token.");
                    save(context, name, email, user.optString("localId", ""), refreshToken);
                    new Handler(Looper.getMainLooper()).post(() -> callback.complete(name, email, null));
                } catch (IOException | JSONException | GeneralSecurityException failure) {
                    new Handler(Looper.getMainLooper()).post(() -> callback.complete(null, null, failure));
                }
            }, "firebase-google-sign-in").start();
        } catch (OperationCanceledException | AuthenticatorException | IOException failure) {
            callback.complete(null, null, failure);
        }
    }

    private static JSONObject exchangeForFirebase(Context context, String accessToken)
            throws IOException, JSONException {
        String apiKey = firebaseApiKey(context);
        JSONObject request = new JSONObject();
        request.put("requestUri", "http://localhost");
        request.put("postBody", "access_token=" + URLEncoder.encode(accessToken, "UTF-8")
                + "&providerId=google.com");
        request.put("returnSecureToken", true);
        request.put("returnIdpCredential", true);

        HttpURLConnection connection = (HttpURLConnection)new URL(
                "https://identitytoolkit.googleapis.com/v1/accounts:signInWithIdp?key="
                        + URLEncoder.encode(apiKey, "UTF-8")).openConnection();
        connection.setRequestMethod("POST");
        connection.setConnectTimeout(15000);
        connection.setReadTimeout(15000);
        connection.setDoOutput(true);
        connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        try {
            try (OutputStream output = connection.getOutputStream()) {
                output.write(request.toString().getBytes(StandardCharsets.UTF_8));
            }
            int status = connection.getResponseCode();
            InputStream response = status >= 200 && status < 300
                    ? connection.getInputStream() : connection.getErrorStream();
            String body = read(response);
            JSONObject json = new JSONObject(body);
            if (status < 200 || status >= 300) {
                String message = json.optJSONObject("error") == null
                        ? "Firebase sign-in failed (HTTP " + status + ")."
                        : json.getJSONObject("error").optString("message", "Firebase sign-in failed.");
                throw new IOException(message);
            }
            return json;
        } finally {
            connection.disconnect();
        }
    }

    private static String firebaseApiKey(Context context) throws IOException, JSONException {
        JSONObject config;
        try (InputStream input = openFirebaseConfig(context)) {
            config = new JSONObject(new String(readBytes(input), StandardCharsets.UTF_8));
        }
        String packageName = context.getPackageName();
        JSONArray clients = config.getJSONArray("client");
        for (int i = 0; i < clients.length(); i++) {
            JSONObject client = clients.getJSONObject(i);
            if (!packageName.equals(client.getJSONObject("client_info").getJSONObject("android_client_info")
                    .optString("package_name", ""))) continue;
            JSONArray keys = client.getJSONArray("api_key");
            if (keys.length() == 0) break;
            String key = keys.getJSONObject(0).optString("current_key", "");
            if (!key.isEmpty()) return key;
        }
        throw new IOException("Firebase config is missing or does not include package " + packageName + ".");
    }

    private static InputStream openFirebaseConfig(Context context) throws IOException {
        try {
            return context.getAssets().open("google-services.json");
        } catch (IOException missing) {
            throw new IOException("Add android/app/google-services.json from your Firebase project, then rebuild the APK.", missing);
        }
    }

    private static void save(Context context, String name, String email, String uid, String refreshToken)
            throws GeneralSecurityException, IOException {
        String encryptedToken = encrypt(refreshToken);
        boolean saved = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString("name", name).putString("email", email).putString("uid", uid)
                .putString("refreshToken", encryptedToken).commit();
        if (!saved) throw new IOException("Could not save the Firebase session.");
    }

    private static String encrypt(String value) throws GeneralSecurityException, IOException {
        SecretKey key = secretKey();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        byte[] ciphertext = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
        byte[] result = new byte[cipher.getIV().length + ciphertext.length];
        System.arraycopy(cipher.getIV(), 0, result, 0, cipher.getIV().length);
        System.arraycopy(ciphertext, 0, result, cipher.getIV().length, ciphertext.length);
        return Base64.encodeToString(result, Base64.NO_WRAP);
    }

    private static String decrypt(String value) throws GeneralSecurityException, IOException {
        if (value.isEmpty()) return "";
        byte[] encrypted;
        try {
            encrypted = Base64.decode(value, Base64.NO_WRAP);
        } catch (IllegalArgumentException invalid) {
            throw new IOException("Invalid encrypted Firebase session.", invalid);
        }
        int ivLength = 12;
        if (encrypted.length <= ivLength) throw new IOException("Invalid encrypted Firebase session.");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, secretKey(), new GCMParameterSpec(128, encrypted, 0, ivLength));
        return new String(cipher.doFinal(encrypted, ivLength, encrypted.length - ivLength), StandardCharsets.UTF_8);
    }

    private static SecretKey secretKey() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(KEY_ALIAS)) return (SecretKey)store.getKey(KEY_ALIAS, null);
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).build());
        return generator.generateKey();
    }

    private static String read(InputStream input) throws IOException {
        return new String(readBytes(input), StandardCharsets.UTF_8);
    }

    private static byte[] readBytes(InputStream input) throws IOException {
        if (input == null) throw new IOException("Firebase returned an empty response.");
        try (InputStream stream = input; ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int count;
            while ((count = stream.read(buffer)) != -1) output.write(buffer, 0, count);
            return output.toByteArray();
        }
    }
}
