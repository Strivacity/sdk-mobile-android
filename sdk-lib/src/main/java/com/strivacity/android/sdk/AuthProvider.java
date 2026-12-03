package com.strivacity.android.sdk;

import android.app.PendingIntent;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.util.Consumer;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import net.openid.appauth.AuthState;
import net.openid.appauth.AuthorizationException;
import net.openid.appauth.AuthorizationRequest;
import net.openid.appauth.AuthorizationResponse;
import net.openid.appauth.AuthorizationService;
import net.openid.appauth.AuthorizationServiceConfiguration;
import net.openid.appauth.ClientAuthentication;
import net.openid.appauth.EndSessionRequest;
import net.openid.appauth.IdToken;
import net.openid.appauth.Preconditions;
import net.openid.appauth.ResponseTypeValues;
import net.openid.appauth.connectivity.ConnectionBuilder;
import net.openid.appauth.connectivity.DefaultConnectionBuilder;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.BiConsumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public class AuthProvider {

    private static final String TAG = "AuthProvider";

    private static final int REQUEST_CODE;
    private static final String[] DEFAULT_SCOPES;

    static {
        REQUEST_CODE = 0;
        DEFAULT_SCOPES = new String[] { "openid", "offline" };
    }

    static AuthProvider INSTANCE;

    private final ObjectMapper objectMapper;

    private final ConnectionBuilder defaultConnectionBuilder;
    private final AuthorizationService authService;
    private final AuthStateManager authStateManager;

    private final Uri issuer;
    private final String clientId;
    private final Uri redirectUri;

    private String[] scopes;
    private String[] prompts;
    private String[] audiences;
    private String[] resources;

    private String loginHint;
    private String acrValues;
    private String uiLocales;
    private Uri postLogoutUri;

    private volatile boolean stepUpInProgress;

    @Nullable
    private FlowResponseCallback flowResponseCallback;

    @Nullable
    private EndSessionCallback endSessionCallback;

    @NonNull
    private final FlowResponseCallback sessionChangeCallback;

    private AuthProvider(
        Context context,
        Uri issuer,
        String clientId,
        Uri redirectUri,
        Storage storage,
        FlowResponseCallback sessionChangeCallback
    ) {
        this.issuer = issuer;
        this.clientId = clientId;
        this.redirectUri = redirectUri;

        this.sessionChangeCallback =
            new FlowResponseCallback() {
                @Override
                public void success(
                    @Nullable String accessToken,
                    @Nullable Map<String, Object> claims
                ) {
                    Log.i(TAG, "Flow completed successfully");
                    sessionChangeCallback.success(accessToken, claims);
                    if (flowResponseCallback != null) {
                        flowResponseCallback.success(accessToken, claims);
                    }
                    if (endSessionCallback != null) {
                        endSessionCallback.finish();
                    }
                    endSessionCallback = null;
                    flowResponseCallback = null;
                }

                @Override
                public void failure(@NonNull AuthFlowException exception) {
                    Log.i(TAG, "Flow failed", exception);
                    sessionChangeCallback.failure(exception);
                    if (flowResponseCallback != null) {
                        flowResponseCallback.failure(exception);
                    }
                    if (endSessionCallback != null) {
                        endSessionCallback.finish();
                    }
                    flowResponseCallback = null;
                }
            };

        defaultConnectionBuilder = DefaultConnectionBuilder.INSTANCE;
        authStateManager = new AuthStateManager(storage);
        authService = new AuthorizationService(context);

        objectMapper = new ObjectMapper();
    }

    /**
     * <p>This method creates an {@link com.strivacity.android.sdk.AuthProvider} instance applying the given parameters.
     * You can implement your own storage logic using {@link com.strivacity.android.sdk.Storage} interface to
     * store the auth state more securely.</p>
     *
     * <p>Default scopes: <i>openid, offline</i>. You can define more scopes using {@link com.strivacity.android.sdk.AuthProvider#withScopes} function.</p>
     * <p>Please make sure you enabled refresh tokens in the client instance on admin console.</p>
     *
     * @param context     Application context
     * @param issuer      The issuer URL
     * @param clientId    Client ID of the client
     * @param redirectUri Redirect URI that is registered in the client
     * @param storage     (Optional) Own implementation of a storage, where the auth state is stored
     * @return {@link com.strivacity.android.sdk.AuthProvider} instance
     * @throws NullPointerException if any field annotated with {@link androidx.annotation.NonNull} has null value
     */
    @NonNull
    @SuppressWarnings("unused")
    public static AuthProvider create(
        @NonNull Context context,
        @NonNull Uri issuer,
        @NonNull String clientId,
        @NonNull Uri redirectUri,
        @Nullable Storage storage,
        @NonNull FlowResponseCallback sessionChangeCallback
    ) {
        Preconditions.checkNotNull(context, "Context cannot be null");
        Preconditions.checkNotNull(issuer, "Issuer cannot be null");
        Preconditions.checkNotNull(clientId, "Client ID cannot be null");
        Preconditions.checkNotNull(redirectUri, "Redirect URI cannot be null");
        Preconditions.checkNotNull(
            sessionChangeCallback,
            "Session change callback cannot be null"
        );

        if (INSTANCE != null) {
            Log.w(
                TAG,
                "AuthProvider was created before, so the old config will be overridden"
            );
        }

        INSTANCE =
            new AuthProvider(
                context,
                issuer,
                clientId,
                redirectUri,
                storage == null ? new StorageImpl(context) : storage,
                sessionChangeCallback
            );

        return INSTANCE;
    }

    void continueAuthorization(@NonNull Intent intent) {
        Preconditions.checkNotNull(
            intent,
            "Expecting authorization intent to be non-null"
        );

        AuthorizationResponse response = AuthorizationResponse.fromIntent(
            intent
        );
        AuthorizationException exception = AuthorizationException.fromIntent(
            intent
        );

        // a step-up must not touch the stored state until its token exchange succeeded
        if (!stepUpInProgress) {
            authStateManager.updateCurrentState(response, exception);
        }

        if (response != null) {
            Log.i(TAG, "authorization success");
            performTokenRequest(response);
        } else {
            Log.w(TAG, "authorization failed");
            if (exception != null) {
                sessionChangeCallback.failure(
                    AuthFlowException.of(
                        exception.error,
                        exception.errorDescription,
                        exception.getCause()
                    )
                );
            } else {
                sessionChangeCallback.failure(AuthFlowException.UNEXPECTED);
            }
        }

        // the step-up is over
        stepUpInProgress = false;
    }

    /**
     * <p>With this method, you can add scopes to the authorization request. If you don't provide any
     * scopes, default scopes are used. The scopes you provide are merged with the default scopes, so you
     * don't need to define those.</p>
     *
     * <p>Default scopes: <i>openid, offline</i>.</p>
     * <p>Please make sure you enabled refresh tokens in the client instance on admin console.</p>
     *
     * @param scopes Scopes you want to send
     * @return {@link AuthProvider} instance
     * @see <a href="https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims">Requesting Claims using Scope Values</a>
     */
    @NonNull
    @SuppressWarnings("unused")
    public AuthProvider withScopes(String... scopes) {
        this.scopes = scopes;
        return this;
    }

    /**
     * With this method, you can define the login hint.
     *
     * @param loginHint Hint about the login identifier
     * @return {@link AuthProvider} instance
     * @see <a href="https://openid.net/specs/openid-connect-core-1_0.html#AuthorizationEndpoint">OpenID Connect Authorization Endpoint section</a>
     */
    @NonNull
    @SuppressWarnings("unused")
    public AuthProvider withLoginHint(String loginHint) {
        this.loginHint = loginHint;
        return this;
    }

    /**
     * With this method, you can define the acr values.
     *
     * @param acrValues Requested authentication context class reference values
     * @return {@link AuthProvider} instance
     * @see <a href="https://openid.net/specs/openid-connect-core-1_0.html#AuthorizationEndpoint">OpenID Connect Authorization Endpoint section</a>
     */
    @NonNull
    @SuppressWarnings("unused")
    public AuthProvider withAcrValues(String acrValues) {
        this.acrValues = acrValues;
        return this;
    }

    /**
     * With this method, you can define the audiences.
     *
     * @param audiences Requested audience values
     * @return {@link AuthProvider} instance
     * @see <a href="https://docs.strivacity.com/docs/oauth2-oidc-properties-setup#allowed-custom-audiences">Custom Audiences documentation</a>
     */
    @NonNull
    @SuppressWarnings("unused")
    public AuthProvider withAudiences(String... audiences) {
        this.audiences = audiences;
        return this;
    }

    /**
     * <p>With this method, you can define one or more resource indicators as described by
     * RFC 8707. Unlike {@link AuthProvider#withAudiences}, every value is sent as its own
     * {@code resource} query parameter on the authorization request, since the specification
     * requires the parameter to be repeatable rather than combined into a single value.</p>
     *
     * @param resources Resource indicator values to request access to
     * @return {@link AuthProvider} instance
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc8707">RFC 8707: Resource Indicators for OAuth 2.0</a>
     */
    @NonNull
    @SuppressWarnings("unused")
    public AuthProvider withResources(String... resources) {
        this.resources = resources;
        return this;
    }

    /**
     * With this method, you can define the ui locales.
     *
     * @param uiLocales End-user's preferred languages
     * @return {@link AuthProvider} instance
     * @see <a href="https://openid.net/specs/openid-connect-core-1_0.html#AuthorizationEndpoint">OpenID Connect Authorization Endpoint section</a>
     */
    @NonNull
    @SuppressWarnings("unused")
    public AuthProvider withUiLocales(String uiLocales) {
        this.uiLocales = uiLocales;
        return this;
    }

    /**
     * With this method, you can add prompts.
     *
     * @param prompts Prompts for reauthentication or consent of the End-User
     * @return {@link AuthProvider} instance
     * @see <a href="https://openid.net/specs/openid-connect-core-1_0.html#AuthorizationEndpoint">OpenID Connect Authorization Endpoint section</a>
     */
    @NonNull
    @SuppressWarnings("unused")
    public AuthProvider withPrompts(String... prompts) {
        this.prompts = prompts;
        return this;
    }

    /**
     * With this method, you can define the redirection URL after logout.
     *
     * @param postLogoutUri Redirection URL after a logout
     * @return {@link AuthProvider} instance
     * @see <a href="https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RedirectionAfterLogout">Redirection to RP After Logout</a>
     */
    @NonNull
    @SuppressWarnings("unused")
    public AuthProvider withPostLogoutUri(Uri postLogoutUri) {
        this.postLogoutUri = postLogoutUri;
        return this;
    }

    /**
     * <p>Using this method you can perform a PKCE Authorization Code flow with token exchange.
     * In the case of a successful login the {@link com.strivacity.android.sdk.FlowResponseCallback#success} method is called
     * returning the accessToken and claims. If there is any error, the {@link com.strivacity.android.sdk.FlowResponseCallback#failure}
     * method is called. If an authenticated state is found, then it returns the accessToken and claims without
     * opening the login page in a custom tab.</p>
     *
     * <p>Please make sure your client's "Token endpoint authentication method" is set to "None" on admin console!</p>
     *
     * @param context  Application context
     * @param callback {@link com.strivacity.android.sdk.FlowResponseCallback} instance that is called from this
     *                 method for return the accessToken and claims, or any error messages. Important: those functions sometimes are not
     *                 called from the main thread.
     * @throws NullPointerException if any field annotated with {@link androidx.annotation.NonNull} has null value
     */
    @SuppressWarnings("unused")
    public void startFlow(
        @NonNull Context context,
        @Nullable FlowResponseCallback callback
    ) {
        startFlow(context, callback, Collections.emptyMap());
    }

    /**
     * <p>Using this method you can perform a PKCE Authorization Code flow with token exchange.
     * If an authenticated state is found, then it returns the accessToken and claims without
     * opening the login page in a custom tab.</p>
     *
     * <p>This is equivalent to calling {@link #startFlow(Context, FlowResponseCallback, Map, boolean)}
     * with {@code skipAuthenticationCheck} set to {@code false}.</p>
     *
     * @param context                      Application context
     * @param callback                     {@link com.strivacity.android.sdk.FlowResponseCallback} instance that is called from this
     *                                     method for return the accessToken and claims, or any error messages. Important: those functions sometimes are not
     *                                     called from the main thread.
     * @param refreshTokenAdditionalParams Additional key-value parameter for token refreshing
     * @throws NullPointerException if any field annotated with {@link androidx.annotation.NonNull} has null value
     */
    @SuppressWarnings("unused")
    public void startFlow(
        @NonNull Context context,
        @Nullable FlowResponseCallback callback,
        Map<String, String> refreshTokenAdditionalParams
    ) {
        startFlow(context, callback, refreshTokenAdditionalParams, false);
    }

    /**
     * <p>Using this method you can perform a PKCE Authorization Code flow with token exchange.
     * In the case of a successful login the {@link com.strivacity.android.sdk.FlowResponseCallback#success} method is called
     * returning the accessToken and claims. If there is any error, the {@link com.strivacity.android.sdk.FlowResponseCallback#failure}
     * method is called. If an authenticated state is found, then it returns the accessToken and claims without
     * opening the login page in a custom tab, unless {@code skipAuthenticationCheck} is {@code true}.</p>
     *
     * <p>Please make sure your client's "Token endpoint authentication method" is set to "None" on admin console!</p>
     *
     * @param context                      Application context
     * @param callback                     {@link com.strivacity.android.sdk.FlowResponseCallback} instance that is called from this
     *                                     method for return the accessToken and claims, or any error messages. Important: those functions sometimes are not
     *                                     called from the main thread.
     * @param refreshTokenAdditionalParams Additional key-value parameter for token refreshing. Ignored when
     *                                     {@code skipAuthenticationCheck} is {@code true}, because no token refresh is attempted.
     * @param skipAuthenticationCheck      When {@code true}, the authenticated state check is skipped and the login page is
     *                                     always opened in a custom tab, even if an authenticated state is found. Use it for
     *                                     StepUp authentication together with {@link #withAcrValues} and {@link #withLoginHint}.
     *                                     On success, the new tokens replace the stored ones. On failure or cancellation, the
     *                                     stored state is left untouched.
     * @throws NullPointerException if any field annotated with {@link androidx.annotation.NonNull} has null value
     */
    @SuppressWarnings("unused")
    public void startFlow(
        @NonNull Context context,
        @Nullable FlowResponseCallback callback,
        Map<String, String> refreshTokenAdditionalParams,
        boolean skipAuthenticationCheck
    ) {
        Preconditions.checkNotNull(context, "Context cannot be null");

        flowResponseCallback = callback;

        BiConsumer<Consumer<Boolean>, Map<String, String>> authenticationCheck = skipAuthenticationCheck
            ? AuthProvider::alwaysUnauthenticated
            : this::checkAuthenticated;

        AuthorizationServiceConfiguration.fetchFromIssuer(
            issuer,
            (configuration, ex) -> {
                if (ex != null) {
                    Log.w(TAG, "error during getting configuration");
                    sessionChangeCallback.failure(
                        AuthFlowException.of(
                            ex.error,
                            ex.errorDescription,
                            ex.getCause()
                        )
                    );
                    return;
                }

                if (configuration == null) {
                    Log.w(TAG, "configuration was not found");
                    sessionChangeCallback.failure(AuthFlowException.UNEXPECTED);
                    return;
                }

                authStateManager.getCurrentState(authState -> {
                    try {
                        // a step-up must not replace the stored state before its token exchange succeeded,
                        // that exchange saves the new configuration
                        if (
                            !skipAuthenticationCheck &&
                            (
                                authState.getAuthorizationServiceConfiguration() ==
                                null ||
                                !objectMapper
                                    .readTree(
                                        authState
                                            .getAuthorizationServiceConfiguration()
                                            .toJsonString()
                                    )
                                    .equals(
                                        objectMapper.readTree(
                                            configuration.toJsonString()
                                        )
                                    )
                            )
                        ) {
                            Log.i(TAG, "configuration changed");
                            authStateManager.setCurrentState(
                                new AuthState(configuration)
                            );
                        }
                    } catch (JsonProcessingException ignored) {
                        Log.i(
                            TAG,
                            "error happened during checking configuration equality, fallback to the new configuration"
                        );
                        authStateManager.setCurrentState(
                            new AuthState(configuration)
                        );
                    }

                    authenticationCheck.accept(
                        isAuthenticated -> {
                            if (isAuthenticated) {
                                Log.i(TAG, "state is authorized");

                                sessionChangeCallback.success(
                                    authState.getAccessToken(),
                                    extractClaimsFromAuthState(authState)
                                );
                            } else {
                                int flags = 0;
                                if (
                                    Build.VERSION.SDK_INT >=
                                    Build.VERSION_CODES.S
                                ) {
                                    flags |= PendingIntent.FLAG_MUTABLE;
                                }

                                // store optional callback to notify call site about the result of auth attempt
                                // in case of process death, this will be null and original call site will not
                                // get notified about the result
                                flowResponseCallback = callback;
                                stepUpInProgress = skipAuthenticationCheck;

                                Intent completeIntent = new Intent(
                                    context,
                                    AuthActivity.class
                                );
                                PendingIntent completePendingIntent = PendingIntent.getActivity(
                                    context,
                                    REQUEST_CODE,
                                    completeIntent,
                                    flags
                                );

                                AuthorizationRequest authorizationRequest = createAuthorizationRequest(
                                    configuration
                                );

                                Log.d(
                                    "AuthProvider",
                                    String.format(
                                        "Authorization URL: %s",
                                        authorizationRequest.toUri()
                                    )
                                );
                                try {
                                    authService.performAuthorizationRequest(
                                        authorizationRequest,
                                        completePendingIntent,
                                        completePendingIntent,
                                        authService
                                            .createCustomTabsIntentBuilder(
                                                authorizationRequest.toUri()
                                            )
                                            .build()
                                    );
                                } catch (ActivityNotFoundException e) {
                                    Log.w(
                                        TAG,
                                        "Could not resolve activity to " +
                                        "open, likely no compatible browser is present on device",
                                        e
                                    );
                                    sessionChangeCallback.failure(
                                        AuthFlowException.browserIntentResolutionFailed(
                                            e
                                        )
                                    );
                                }
                            }
                        },
                        refreshTokenAdditionalParams
                    );
                });
            },
            defaultConnectionBuilder
        );
    }

    /**
     * Returns a valid accessToken if it is not expired, otherwise it tries to refresh it using the refresh token.
     * If there is any error, the {@link com.strivacity.android.sdk.FlowResponseCallback#failure}
     * method is called. Only the accessToken can have non null value in {@link com.strivacity.android.sdk.FlowResponseCallback#success}
     * parameters. Claims are also returned if those are presented.
     *
     * @param callback {@link com.strivacity.android.sdk.FlowResponseCallback} instance that is called from this
     *                 method for return the accessToken and claims, or any error messages. Important: those functions sometimes are not
     *                 called from the main thread.
     * @throws NullPointerException if any field annotated with {@link androidx.annotation.NonNull} has null value
     */
    @SuppressWarnings("unused")
    public void getAccessToken(@NonNull FlowResponseCallback callback) {
        getAccessToken(callback, Collections.emptyMap());
    }

    /**
     * Returns a valid accessToken if it is not expired, otherwise it tries to refresh it using the refresh token.
     * If there is any error, the {@link com.strivacity.android.sdk.FlowResponseCallback#failure}
     * method is called. Only the accessToken can have non null value in {@link com.strivacity.android.sdk.FlowResponseCallback#success}
     * parameters. Claims are also returned if those are presented.
     *
     * @param callback                     {@link com.strivacity.android.sdk.FlowResponseCallback} instance that is called from this
     *                                     method for return the accessToken and claims, or any error messages. Important: those functions sometimes are not
     *                                     called from the main thread.
     * @param refreshTokenAdditionalParams Additional key-value parameter for token refreshing
     * @throws NullPointerException if any field annotated with {@link androidx.annotation.NonNull} has null value
     */
    @SuppressWarnings("unused")
    public void getAccessToken(
        @NonNull FlowResponseCallback callback,
        @NonNull Map<String, String> refreshTokenAdditionalParams
    ) {
        Preconditions.checkNotNull(callback, "Callback cannot be null");
        Preconditions.checkNotNull(
            refreshTokenAdditionalParams,
            "Refresh token additional params cannot be null"
        );

        authStateManager.getCurrentState(authState ->
            authState.performActionWithFreshTokens(
                authService,
                refreshTokenAdditionalParams,
                (accessToken, idToken, ex) -> {
                    if (ex != null) {
                        callback.failure(
                            AuthFlowException.of(
                                ex.error,
                                ex.errorDescription,
                                ex.getCause()
                            )
                        );
                        return;
                    }

                    authStateManager.setCurrentState(authState);

                    callback.success(
                        accessToken,
                        extractClaimsFromAuthState(authState)
                    );
                }
            )
        );
    }

    /**
     * Returns claims from the last response of saved auth state.
     *
     * @param claimConsumer Claims if is presented otherwise null
     */
    @SuppressWarnings("unused")
    public void getLastRetrievedClaims(
        Consumer<Map<String, Object>> claimConsumer
    ) {
        authStateManager.getCurrentState(authState ->
            claimConsumer.accept(extractClaimsFromAuthState(authState))
        );
    }

    /**
     * This method tries to log out the authenticated account, and set the current state. If the state
     * has configuration, then only the configuration is saved in the storage, otherwise it
     * resets the current state to null and clear the storage. A custom tab appears with the logout
     * page of the Strivacity application if it successfully logged out the account. If the logout is
     * performed, then {@link com.strivacity.android.sdk.EndSessionCallback#finish} function called.
     *
     * @param context  Application context
     * @param callback {@link com.strivacity.android.sdk.EndSessionCallback} instance that is called
     *                 after logout performed. Important: that function sometimes is not called from the main thread.
     * @throws NullPointerException if any field annotated with {@link androidx.annotation.NonNull} has null value
     */
    @SuppressWarnings("unused")
    public void logout(
        @NonNull Context context,
        @Nullable EndSessionCallback callback
    ) {
        Preconditions.checkNotNull(context, "Context cannot be null");

        endSessionCallback = callback;

        authStateManager.getCurrentState(authState -> {
            AuthorizationServiceConfiguration configuration = authState.getAuthorizationServiceConfiguration();

            if (configuration == null) {
                authStateManager.resetCurrentState();
                sessionChangeCallback.success(null, null);
            } else {
                EndSessionRequest.Builder endSessionRequestBuilder = new EndSessionRequest.Builder(
                    configuration
                )
                    .setIdTokenHint(authState.getIdToken());

                if (postLogoutUri != null) {
                    endSessionRequestBuilder.setPostLogoutRedirectUri(
                        postLogoutUri
                    );
                }

                EndSessionRequest endSessionRequest = endSessionRequestBuilder.build();

                int flags = 0;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    flags |= PendingIntent.FLAG_MUTABLE;
                }

                Intent endSessionIntent = new Intent(
                    context,
                    EndSessionActivity.class
                );

                authService.performEndSessionRequest(
                    endSessionRequest,
                    PendingIntent.getActivity(
                        context,
                        0,
                        endSessionIntent,
                        flags
                    ),
                    PendingIntent.getActivity(
                        context,
                        0,
                        endSessionIntent,
                        flags
                    )
                );

                authStateManager.setCurrentState(new AuthState(configuration));
            }
        });
    }

    /**
     * Invoked when Logout has completed from {@link EndSessionActivity}
     */
    void continueLogout() {
        sessionChangeCallback.success(null, null);
    }

    /**
     * With this method you can easily check if a state is authenticated or not. It also
     * tries to refresh the access token if needed. If the state is not authenticated or
     * it cannot refresh the access token, false returns, otherwise true.
     *
     * @param authenticated This returns if the state is authenticated or not
     * @throws NullPointerException if any field annotated with {@link androidx.annotation.NonNull} has null value
     */
    @SuppressWarnings("unused")
    public void checkAuthenticated(@NonNull Consumer<Boolean> authenticated) {
        checkAuthenticated(authenticated, Collections.emptyMap());
    }

    /**
     * With this method you can easily check if a state is authenticated or not. It also
     * tries to refresh the access token if needed. If the state is not authenticated or
     * it cannot refresh the access token, false returns, otherwise true.
     *
     * @param authenticated                This returns if the state is authenticated or not
     * @param refreshTokenAdditionalParams Additional parameters for token refreshing (can be accessible in refresh token hook)
     * @throws NullPointerException if any field annotated with {@link androidx.annotation.NonNull} has null value
     */
    @SuppressWarnings("unused")
    public void checkAuthenticated(
        @NonNull Consumer<Boolean> authenticated,
        @NonNull Map<String, String> refreshTokenAdditionalParams
    ) {
        Preconditions.checkNotNull(authenticated, "Consumer cannot be null");
        Preconditions.checkNotNull(
            refreshTokenAdditionalParams,
            "Additional parameters cannot be null"
        );

        authStateManager.getCurrentState(authState -> {
            if (authState.isAuthorized() && !authState.getNeedsTokenRefresh()) {
                Log.i(TAG, "authorized and don't need refresh token");
                authenticated.accept(true);
                return;
            }

            authState.performActionWithFreshTokens(
                authService,
                refreshTokenAdditionalParams,
                (accessToken, idToken, ex) -> {
                    Log.i(TAG, "refresh token request");

                    if (accessToken == null || ex != null) {
                        Log.i(TAG, "not refreshed");
                        authenticated.accept(false);
                        return;
                    }

                    authStateManager.setCurrentState(authState);

                    Log.i(TAG, "refreshed");
                    authenticated.accept(true);
                }
            );
        });
    }

    /**
     * Used instead of {@link #checkAuthenticated(Consumer, Map)} when the authentication check is
     * skipped: it always reports an unauthenticated state.
     */
    private static void alwaysUnauthenticated(
        Consumer<Boolean> authenticated,
        Map<String, String> refreshTokenAdditionalParams
    ) {
        authenticated.accept(false);
    }

    /**
     * With this method you can get the last token response additional parameters. This can be
     * useful if you are using token refresh hook and you would like to pass additional information
     * back to your application.
     *
     * @param additionalParameters This returns additional parameters (can be empty if not exist)
     * @throws NullPointerException if any field annotated with {@link androidx.annotation.NonNull} has null value
     */
    public void getLastTokenResponseAdditionalParameters(
        @NonNull Consumer<Map<String, String>> additionalParameters
    ) {
        Preconditions.checkNotNull(
            additionalParameters,
            "Consumer cannot be null"
        );

        authStateManager.getCurrentState(authState -> {
            if (authState == null || authState.getLastTokenResponse() == null) {
                additionalParameters.accept(Collections.emptyMap());
            } else {
                additionalParameters.accept(
                    authState.getLastTokenResponse().additionalParameters
                );
            }
        });
    }

    private AuthorizationRequest createAuthorizationRequest(
        AuthorizationServiceConfiguration configuration
    ) {
        AuthorizationRequest.Builder requestBuilder = new AuthorizationRequest.Builder(
            configurationWithResourceIndicators(configuration),
            clientId,
            ResponseTypeValues.CODE,
            redirectUri
        )
            .setScopes(
                Stream
                    .concat(
                        Arrays.stream(DEFAULT_SCOPES),
                        scopes == null ? Stream.empty() : Arrays.stream(scopes)
                    )
                    .collect(Collectors.toSet())
            );

        if (loginHint != null) {
            requestBuilder.setLoginHint(loginHint);
        }

        if (uiLocales != null) {
            requestBuilder.setUiLocales(this.uiLocales);
        }

        if (prompts != null) {
            requestBuilder.setPromptValues(prompts);
        }

        Map<String, String> additionalParams = new HashMap<>();

        if (acrValues != null) {
            additionalParams.put("acr_values", acrValues);
        }

        Optional
            .ofNullable(audiences)
            .map(auds ->
                Arrays
                    .stream(auds)
                    .filter(s -> s != null && !s.isBlank())
                    .collect(Collectors.joining(" "))
            )
            .filter(s -> !s.isBlank())
            .ifPresent(audParam -> additionalParams.put("audience", audParam));

        requestBuilder.setAdditionalParameters(additionalParams);

        return requestBuilder.build();
    }

    /**
     * AppAuth's {@code AuthorizationRequest.Builder#setAdditionalParameters} only accepts a
     * {@code Map<String, String>}, so it cannot represent the repeated {@code resource} query
     * parameter required by RFC 8707. Instead, the resource values are appended directly to the
     * authorization endpoint URI: {@link AuthorizationRequest#toUri()} builds the final request
     * URI via {@code configuration.authorizationEndpoint.buildUpon()}, so any query parameters
     * already present on the endpoint are preserved and all other request parameters are simply
     * appended after them.
     */
    private AuthorizationServiceConfiguration configurationWithResourceIndicators(
        AuthorizationServiceConfiguration configuration
    ) {
        if (resources == null) {
            return configuration;
        }

        Uri.Builder endpointBuilder = configuration.authorizationEndpoint.buildUpon();
        boolean appended = false;
        for (String resource : resources) {
            if (resource != null && !resource.isBlank()) {
                endpointBuilder.appendQueryParameter("resource", resource);
                appended = true;
            }
        }

        if (!appended) {
            return configuration;
        }

        return new AuthorizationServiceConfiguration(
            endpointBuilder.build(),
            configuration.tokenEndpoint,
            configuration.registrationEndpoint,
            configuration.endSessionEndpoint
        );
    }

    private void performTokenRequest(AuthorizationResponse response) {
        final boolean stepUp = stepUpInProgress;

        if (response == null) {
            sessionChangeCallback.failure(AuthFlowException.UNEXPECTED);
            return;
        }

        authStateManager.getCurrentState(currentState -> {
            // a step-up exchanges into a fresh state, so the stored one stays untouched until success
            AuthState authState = stepUp
                ? new AuthState(response, null)
                : currentState;

            try {
                authService.performTokenRequest(
                    response.createTokenExchangeRequest(),
                    authState.getClientAuthentication(),
                    (tokenResponse, exception) -> {
                        if (!stepUp) {
                            authStateManager.updateCurrentState(
                                tokenResponse,
                                exception
                            );
                        } else if (tokenResponse != null) {
                            authState.update(tokenResponse, null);
                            authStateManager.setCurrentState(authState);
                        }

                        if (tokenResponse != null) {
                            sessionChangeCallback.success(
                                tokenResponse.accessToken,
                                extractClaimsFromAuthState(authState)
                            );
                        } else {
                            if (exception != null) {
                                sessionChangeCallback.failure(
                                    AuthFlowException.of(
                                        exception.error,
                                        exception.errorDescription,
                                        exception.getCause()
                                    )
                                );
                            } else {
                                sessionChangeCallback.failure(
                                    AuthFlowException.UNEXPECTED
                                );
                            }
                        }
                    }
                );
            } catch (ClientAuthentication.UnsupportedAuthenticationMethod ex) {
                sessionChangeCallback.failure(
                    AuthFlowException.unsupportedAuthenticationMethod(
                        ex.getUnsupportedAuthenticationMethod(),
                        ex.getCause()
                    )
                );
            }
        });
    }

    private Map<String, Object> extractClaimsFromAuthState(
        AuthState authState
    ) {
        IdToken parsedToken = authState.getParsedIdToken();
        if (parsedToken == null) {
            return null;
        }
        return parsedToken.additionalClaims;
    }
}
