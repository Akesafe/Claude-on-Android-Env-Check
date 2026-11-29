package com.example.risksignalinspector;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Insets;
import android.graphics.PorterDuff;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.example.risksignalinspector.SignalModels.AuditSnapshot;
import com.example.risksignalinspector.SignalModels.DetailEntry;
import com.example.risksignalinspector.SignalModels.IpResult;
import com.example.risksignalinspector.SignalModels.Level;
import com.example.risksignalinspector.SignalModels.SimpleRow;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

public class MainActivity extends Activity {

    private static final String TAG = "MainActivity";
    private static final String GITHUB_URL = "https://github.com/Akesafe/Claude-on-Android-Env-Check";
    private static final String PREFS_NAME = "app_prefs";
    private static final String KEY_LANG = "app_lang";
    private static final long REFRESH_DEBOUNCE_MS = 400L;

    // Claude / Anthropic 暖纸面配色体系（Pampas + Crail + Warm Ink）
    private static final int COLOR_PAMPAS = 0xFFF4F3EE;
    private static final int COLOR_SURFACE = 0xFFFFFFFF;
    private static final int COLOR_CRAIL = 0xFFC15F3C;
    private static final int COLOR_INK = 0xFF141413;
    private static final int COLOR_BODY = 0xFF3D3C38;
    private static final int COLOR_SECONDARY = 0xFF57554F;
    private static final int COLOR_MUTED = 0xFF78756E;
    private static final int COLOR_BORDER = 0xFFE5E2D9;
    private static final int COLOR_PILL_BG = 0xFFEBE8DF;
    private static final int COLOR_PILL_BORDER = 0xFFDCD8CC;
    private static final int COLOR_LINK_BG = 0xFFF7F0EA;
    private static final int COLOR_DISABLED_BG = 0xFFE5E2D9;
    private static final int COLOR_DISABLED_TEXT = 0xFF9E9A90;
    private static final int COLOR_ALERT_BG = 0xFFFCEAE6;
    private static final int COLOR_ALERT_BORDER = 0xFFF0C7BD;
    private static final int COLOR_ALERT_TEXT = 0xFF9F3124;
    private static final int COLOR_WARN_BG = 0xFFFBF0DD;
    private static final int COLOR_WARN_BORDER = 0xFFEDD6AE;
    private static final int COLOR_WARN_TEXT = 0xFF8C5110;
    private static final int COLOR_OK_BG = 0xFFE6F3EC;
    private static final int COLOR_OK_BORDER = 0xFFC2E1D0;
    private static final int COLOR_OK_TEXT = 0xFF1F5E3D;

    private Context uiContext;
    private boolean showingInfoPage = false;
    private LinearLayout rootLayout;
    private LinearLayout topBar;
    private TextView topTitleView;
    private TextView topLangBtn;
    private TextView topRightBtn;
    private ScrollView scrollView;
    private LinearLayout bodyContainer;

    private AuditSnapshot snapshot;
    private IpResult ipResult = new IpResult();
    private ExitIpChecker.Cancellable activeIpCheck;
    private final AtomicInteger ipRequestSeq = new AtomicInteger(0);
    private final List<String> liveEvents = new ArrayList<>();
    private final SimpleDateFormat timeFmt = new SimpleDateFormat("HH:mm:ss", Locale.US);

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private boolean pendingFetchIp = false;
    private final Runnable debouncedRefreshTask = new Runnable() {
        @Override
        public void run() {
            if (isFinishing() || isDestroyed()) return;
            boolean fetchIp = pendingFetchIp;
            pendingFetchIp = false;
            refreshAll(fetchIp);
        }
    };

    private BroadcastReceiver airplaneReceiver;
    private ConnectivityManager connectivityManager;
    private ConnectivityManager.NetworkCallback networkCallback;

    @Override
    protected void attachBaseContext(Context newBase) {
        SharedPreferences prefs = newBase.getSharedPreferences(PREFS_NAME, MODE_PRIVATE);
        String savedLang = prefs.getString(KEY_LANG, "");
        if ("zh".equals(savedLang) || "en".equals(savedLang)) {
            Configuration config = new Configuration(newBase.getResources().getConfiguration());
            config.setLocale("zh".equals(savedLang) ? Locale.SIMPLIFIED_CHINESE : Locale.ENGLISH);
            super.attachBaseContext(newBase.createConfigurationContext(config));
        } else {
            super.attachBaseContext(newBase);
        }
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        uiContext = this;

        Window window = getWindow();
        window.setStatusBarColor(COLOR_PAMPAS);

        rootLayout = new LinearLayout(this);
        rootLayout.setOrientation(LinearLayout.VERTICAL);
        rootLayout.setBackgroundColor(COLOR_PAMPAS);

        topBar = buildTopBar();
        rootLayout.addView(topBar);

        View topDivider = new View(this);
        topDivider.setBackgroundColor(COLOR_BORDER);
        rootLayout.addView(topDivider, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        scrollView = new ScrollView(this);
        scrollView.setFillViewport(true);
        scrollView.setClipToPadding(false);
        bodyContainer = new LinearLayout(this);
        bodyContainer.setOrientation(LinearLayout.VERTICAL);
        bodyContainer.setPadding(dp(16), dp(14), dp(16), dp(28));
        scrollView.addView(bodyContainer);

        rootLayout.addView(scrollView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(rootLayout);
        applyLightStatusBar(window);

        applySystemBarInsets();
        refreshAll(false);
        registerLiveMonitors();
        scheduleRefresh(true);
    }

    private void applyLightStatusBar(Window window) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            WindowInsetsController ctrl = window.getInsetsController();
            if (ctrl != null) {
                ctrl.setSystemBarsAppearance(
                        WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS,
                        WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS);
            }
        } else {
            @SuppressWarnings("deprecation")
            int flags = window.getDecorView().getSystemUiVisibility() | View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            @SuppressWarnings("deprecation")
            View decor = window.getDecorView();
            decor.setSystemUiVisibility(flags);
        }
    }

    private void toggleLanguage() {
        boolean currentlyZh = uiContext.getResources().getConfiguration()
                .getLocales().get(0).getLanguage().startsWith("zh");
        String nextLang = currentlyZh ? "en" : "zh";
        getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
                .edit()
                .putString(KEY_LANG, nextLang)
                .apply();
        Configuration config = new Configuration(getResources().getConfiguration());
        config.setLocale("zh".equals(nextLang) ? Locale.SIMPLIFIED_CHINESE : Locale.ENGLISH);
        uiContext = createConfigurationContext(config);
        snapshot = SignalCollectors.collect(uiContext, ipResult);
        renderCurrentPage();
    }

    private String tr(int resId) {
        return uiContext.getString(resId);
    }

    private String tr(int resId, Object... args) {
        return uiContext.getString(resId, args);
    }

    private void applySystemBarInsets() {
        final int baseTopPad = dp(12);
        final int baseHPad = dp(16);
        final int baseBottomPad = dp(12);
        final int baseBodyBottom = dp(28);

        rootLayout.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            @Override
            public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                int statusTop;
                int navBottom;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    Insets sys = insets.getInsets(
                            WindowInsets.Type.statusBars() | WindowInsets.Type.displayCutout());
                    Insets nav = insets.getInsets(WindowInsets.Type.navigationBars());
                    statusTop = sys.top;
                    navBottom = nav.bottom;
                } else {
                    @SuppressWarnings("deprecation")
                    int top = insets.getSystemWindowInsetTop();
                    @SuppressWarnings("deprecation")
                    int bottom = insets.getSystemWindowInsetBottom();
                    statusTop = top;
                    navBottom = bottom;
                }
                topBar.setPadding(baseHPad, baseTopPad + statusTop, baseHPad, baseBottomPad);
                bodyContainer.setPadding(dp(16), dp(14), dp(16), baseBodyBottom + navBottom);
                return insets;
            }
        });
        rootLayout.requestApplyInsets();
    }

    @Override
    public void onBackPressed() {
        if (showingInfoPage) {
            switchPage(false);
            return;
        }
        super.onBackPressed();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        mainHandler.removeCallbacksAndMessages(null);
        if (activeIpCheck != null) {
            activeIpCheck.cancel();
            activeIpCheck = null;
        }
        if (airplaneReceiver != null) {
            try {
                unregisterReceiver(airplaneReceiver);
            } catch (Exception e) {
                Log.w(TAG, "Failed to unregister airplaneReceiver", e);
            }
        }
        if (connectivityManager != null && networkCallback != null) {
            try {
                connectivityManager.unregisterNetworkCallback(networkCallback);
            } catch (Exception e) {
                Log.w(TAG, "Failed to unregister networkCallback", e);
            }
        }
    }

    private LinearLayout buildTopBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(COLOR_PAMPAS);
        bar.setPadding(dp(16), dp(12), dp(16), dp(12));

        ImageView spark = new ImageView(this);
        spark.setImageResource(R.drawable.ic_brand_spark);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(dp(18), dp(18));
        slp.rightMargin = dp(8);
        bar.addView(spark, slp);

        topTitleView = new TextView(this);
        topTitleView.setText(tr(R.string.app_name));
        topTitleView.setTextColor(COLOR_INK);
        topTitleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f);
        topTitleView.setTypeface(Typeface.SERIF, Typeface.BOLD);
        bar.addView(topTitleView, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        topLangBtn = new TextView(this);
        topLangBtn.setText(tr(R.string.btn_switch_lang));
        topLangBtn.setTextColor(COLOR_INK);
        topLangBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        topLangBtn.setTypeface(Typeface.DEFAULT_BOLD);
        topLangBtn.setPadding(dp(11), dp(6), dp(11), dp(6));
        topLangBtn.setBackground(roundRect(COLOR_SURFACE, COLOR_PILL_BORDER, dp(16)));
        topLangBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                toggleLanguage();
            }
        });
        LinearLayout.LayoutParams langLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        langLp.rightMargin = dp(8);
        bar.addView(topLangBtn, langLp);

        topRightBtn = new TextView(this);
        topRightBtn.setText(tr(R.string.btn_info));
        topRightBtn.setTextColor(COLOR_INK);
        topRightBtn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        topRightBtn.setTypeface(Typeface.DEFAULT_BOLD);
        topRightBtn.setPadding(dp(13), dp(6), dp(13), dp(6));
        topRightBtn.setBackground(roundRect(COLOR_SURFACE, COLOR_PILL_BORDER, dp(16)));
        topRightBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                switchPage(!showingInfoPage);
            }
        });
        bar.addView(topRightBtn);

        return bar;
    }

    private void switchPage(boolean showInfo) {
        showingInfoPage = showInfo;
        renderCurrentPage();
        scrollView.scrollTo(0, 0);
    }

    private void scheduleRefresh(boolean fetchIp) {
        if (fetchIp) pendingFetchIp = true;
        mainHandler.removeCallbacks(debouncedRefreshTask);
        mainHandler.postDelayed(debouncedRefreshTask, REFRESH_DEBOUNCE_MS);
    }

    private void refreshAll(boolean fetchIp) {
        if (fetchIp) {
            mainHandler.removeCallbacks(debouncedRefreshTask);
            pendingFetchIp = false;
            if (activeIpCheck != null) {
                activeIpCheck.cancel();
            }
            final int reqId = ipRequestSeq.incrementAndGet();
            ipResult = new IpResult();
            ipResult.finished = false;
            activeIpCheck = ExitIpChecker.checkAsync(new ExitIpChecker.Callback() {
                @Override
                public void onResult(final IpResult res) {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            if (isFinishing() || isDestroyed()) return;
                            if (reqId != ipRequestSeq.get()) return;
                            ipResult = res;
                            snapshot = SignalCollectors.collect(uiContext, ipResult);
                            renderCurrentPage();
                        }
                    });
                }
            });
        }
        snapshot = SignalCollectors.collect(uiContext, ipResult);
        renderCurrentPage();
    }

    private void renderCurrentPage() {
        topLangBtn.setText(tr(R.string.btn_switch_lang));
        bodyContainer.removeAllViews();
        if (showingInfoPage) {
            topTitleView.setText(tr(R.string.title_info));
            topRightBtn.setText(tr(R.string.btn_back));
            renderInfoPage();
        } else {
            topTitleView.setText(tr(R.string.app_name));
            topRightBtn.setText(tr(R.string.btn_info));
            renderMainPage();
        }
    }

    private void renderMainPage() {
        if (snapshot == null) return;

        LinearLayout listCard = createCard();
        listCard.setPadding(dp(16), dp(6), dp(16), dp(6));

        for (int i = 0; i < snapshot.mainRows.size(); i++) {
            if (i > 0) {
                View div = new View(this);
                div.setBackgroundColor(COLOR_BORDER);
                listCard.addView(div, new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));
            }
            listCard.addView(buildSimpleRowView(snapshot.mainRows.get(i)));
        }
        bodyContainer.addView(listCard);

        bodyContainer.addView(buildHeroBanner(snapshot));

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        rlp.topMargin = dp(2);
        btnRow.setLayoutParams(rlp);

        TextView refreshBtn = makeBigButton(tr(R.string.btn_recheck), COLOR_CRAIL, 0, Color.WHITE,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        refreshAll(true);
                        Toast.makeText(MainActivity.this, tr(R.string.toast_rechecking), Toast.LENGTH_SHORT).show();
                    }
                });
        LinearLayout.LayoutParams b1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        b1.rightMargin = dp(10);
        btnRow.addView(refreshBtn, b1);

        TextView infoBtn = makeBigButton(tr(R.string.btn_view_details), COLOR_PILL_BG, COLOR_PILL_BORDER, COLOR_INK,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        switchPage(true);
                    }
                });
        btnRow.addView(infoBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        bodyContainer.addView(btnRow);
    }

    private View buildHeroBanner(AuditSnapshot snap) {
        int bgColor;
        int borderColor;
        int titleColor;
        String headline;
        String sub;

        boolean hasCnIp = ipResult != null && ipResult.finished && ipResult.hasAnyCnLeak();

        if (snap.alertCount > 0) {
            bgColor = COLOR_ALERT_BG;
            borderColor = COLOR_ALERT_BORDER;
            titleColor = COLOR_ALERT_TEXT;
            headline = tr(R.string.hero_alert_title, snap.alertCount);
            if (hasCnIp) {
                sub = snap.warnCount > 0
                        ? tr(R.string.hero_cn_leak_sub_warn, snap.warnCount)
                        : tr(R.string.hero_cn_leak_sub);
            } else {
                sub = snap.warnCount > 0
                        ? tr(R.string.hero_alert_sub_warn, snap.warnCount)
                        : tr(R.string.hero_alert_sub);
            }
        } else if (snap.warnCount > 0) {
            bgColor = COLOR_WARN_BG;
            borderColor = COLOR_WARN_BORDER;
            titleColor = COLOR_WARN_TEXT;
            headline = tr(R.string.hero_warn_title, snap.warnCount);
            sub = tr(R.string.hero_warn_sub);
        } else {
            bgColor = COLOR_OK_BG;
            borderColor = COLOR_OK_BORDER;
            titleColor = COLOR_OK_TEXT;
            headline = tr(R.string.hero_ok_title);
            sub = tr(R.string.hero_ok_sub);
        }

        LinearLayout hero = new LinearLayout(this);
        hero.setOrientation(LinearLayout.HORIZONTAL);
        hero.setGravity(Gravity.CENTER_VERTICAL);
        hero.setBackground(roundRect(bgColor, borderColor, dp(16)));
        hero.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(12);
        hero.setLayoutParams(lp);

        LinearLayout textCol = new LinearLayout(this);
        textCol.setOrientation(LinearLayout.VERTICAL);

        TextView t = new TextView(this);
        t.setText(headline);
        t.setTextColor(titleColor);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, 19.5f);
        t.setTypeface(Typeface.SERIF, Typeface.BOLD);
        textCol.addView(t);

        TextView s = new TextView(this);
        s.setText(sub);
        s.setTextColor(titleColor);
        s.setAlpha(0.88f);
        s.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.6f);
        s.setPadding(0, dp(4), 0, 0);
        textCol.addView(s);

        hero.addView(textCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        if (hasCnIp) {
            ImageView meme = new ImageView(this);
            meme.setImageResource(R.drawable.cn_meme);
            meme.setScaleType(ImageView.ScaleType.FIT_CENTER);
            meme.setBackground(roundRect(Color.WHITE, 0, dp(10)));
            meme.setClipToOutline(true);
            LinearLayout.LayoutParams mlp = new LinearLayout.LayoutParams(dp(90), dp(84));
            mlp.leftMargin = dp(12);
            hero.addView(meme, mlp);
        }

        return hero;
    }

    private View buildSimpleRowView(SimpleRow row) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(13), 0, dp(13));

        LinearLayout headerRow = new LinearLayout(this);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);

        if (row.iconRes != 0) {
            ImageView icon = new ImageView(this);
            icon.setImageResource(row.iconRes);
            int tint = (row.level == Level.ALERT) ? COLOR_ALERT_TEXT
                    : (row.level == Level.WARN ? COLOR_CRAIL : COLOR_MUTED);
            icon.setColorFilter(tint, PorterDuff.Mode.SRC_IN);
            LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(dp(20), dp(20));
            ilp.rightMargin = dp(9);
            headerRow.addView(icon, ilp);
        }

        TextView title = new TextView(this);
        title.setText(row.title);
        title.setTextColor(COLOR_INK);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16.5f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        headerRow.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView badge = new TextView(this);
        badge.setText(row.statusText);
        badge.setTextColor(row.level.textColor);
        badge.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.2f);
        badge.setTypeface(Typeface.DEFAULT_BOLD);
        badge.setPadding(dp(10), dp(4), dp(10), dp(4));
        badge.setBackground(roundRect(row.level.bgColor, 0, dp(12)));
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        blp.leftMargin = dp(10);
        headerRow.addView(badge, blp);

        box.addView(headerRow);

        if (row.brief != null && !row.brief.isEmpty()) {
            TextView brief = new TextView(this);
            brief.setText(row.brief);
            brief.setTextColor(COLOR_MUTED);
            brief.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
            brief.setLineSpacing(dp(2), 1.12f);
            brief.setPadding(dp(4), dp(5), 0, 0);
            box.addView(brief);
        }

        return box;
    }

    private void renderInfoPage() {
        if (snapshot == null) return;

        LinearLayout guideCard = createCard();
        guideCard.addView(makeSectionTitle(tr(R.string.sec_guide)));
        TextView guideText = new TextView(this);
        guideText.setText(tr(R.string.guide_body));
        guideText.setTextColor(COLOR_BODY);
        guideText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        guideText.setLineSpacing(dp(2), 1.18f);
        guideText.setPadding(0, dp(8), 0, 0);
        guideCard.addView(guideText);

        TextView repoLabel = new TextView(this);
        repoLabel.setText(tr(R.string.label_repo));
        repoLabel.setTextColor(COLOR_INK);
        repoLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        repoLabel.setTypeface(Typeface.DEFAULT_BOLD);
        repoLabel.setPadding(0, dp(12), 0, dp(4));
        guideCard.addView(repoLabel);

        TextView repoLink = new TextView(this);
        repoLink.setText(GITHUB_URL);
        repoLink.setTextColor(COLOR_CRAIL);
        repoLink.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.2f);
        repoLink.setTypeface(Typeface.MONOSPACE);
        repoLink.setBackground(roundRect(COLOR_LINK_BG, COLOR_BORDER, dp(10)));
        repoLink.setPadding(dp(10), dp(8), dp(10), dp(8));
        repoLink.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(GITHUB_URL)));
                } catch (Exception e) {
                    Log.w(TAG, "No browser available, copying link", e);
                    copyText(tr(R.string.label_github_link), GITHUB_URL);
                }
            }
        });
        repoLink.setOnLongClickListener(new View.OnLongClickListener() {
            @Override
            public boolean onLongClick(View v) {
                copyText(tr(R.string.label_github_link), GITHUB_URL);
                return true;
            }
        });
        guideCard.addView(repoLink);

        bodyContainer.addView(guideCard);

        LinearLayout techCard = createCard();
        techCard.addView(makeSectionTitle(tr(R.string.sec_tech_details)));
        for (int i = 0; i < snapshot.techDetails.size(); i++) {
            final DetailEntry d = snapshot.techDetails.get(i);
            if (i > 0) {
                View div = new View(this);
                div.setBackgroundColor(COLOR_BORDER);
                LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
                dlp.topMargin = dp(10);
                dlp.bottomMargin = dp(10);
                techCard.addView(div, dlp);
            }
            TextView dt = new TextView(this);
            dt.setText(d.title);
            dt.setTextColor(COLOR_INK);
            dt.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
            dt.setTypeface(Typeface.DEFAULT_BOLD);
            dt.setPadding(0, i == 0 ? dp(8) : 0, 0, dp(4));
            techCard.addView(dt);

            TextView dc = new TextView(this);
            dc.setText(d.content);
            dc.setTextColor(COLOR_SECONDARY);
            dc.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
            if (d.monospace) dc.setTypeface(Typeface.MONOSPACE);
            dc.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    copyText(d.title, d.content);
                }
            });
            techCard.addView(dc);
        }
        bodyContainer.addView(techCard);

        LinearLayout logCard = createCard();
        logCard.addView(makeSectionTitle(tr(R.string.sec_live_events)));
        TextView logTv = new TextView(this);
        if (liveEvents.isEmpty()) {
            logTv.setText(tr(R.string.live_events_empty));
        } else {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < liveEvents.size(); i++) {
                if (i > 0) sb.append('\n');
                sb.append(liveEvents.get(i));
            }
            logTv.setText(sb.toString());
        }
        logTv.setTextColor(COLOR_SECONDARY);
        logTv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        logTv.setTypeface(Typeface.MONOSPACE);
        logTv.setPadding(0, dp(6), 0, 0);
        logCard.addView(logTv);
        bodyContainer.addView(logCard);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.VERTICAL);

        TextView copyBtn = makeBigButton(tr(R.string.btn_copy_report), COLOR_CRAIL, 0, Color.WHITE,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        copyText(tr(R.string.label_full_report),
                                snapshot.toFullDetailText(uiContext, liveEvents));
                    }
                });
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        clp.bottomMargin = dp(8);
        actions.addView(copyBtn, clp);

        LinearLayout subRow = new LinearLayout(this);
        subRow.setOrientation(LinearLayout.HORIZONTAL);
        TextView claudeBtn = makeBigButton(
                tr(snapshot.claudeInstalled ? R.string.btn_claude_settings : R.string.btn_claude_not_installed),
                snapshot.claudeInstalled ? COLOR_INK : COLOR_DISABLED_BG,
                0,
                snapshot.claudeInstalled ? Color.WHITE : COLOR_DISABLED_TEXT,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        if (!snapshot.claudeInstalled) return;
                        try {
                            Intent i = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
                            i.setData(Uri.parse("package:" + SignalCollectors.CLAUDE_PKG));
                            startActivity(i);
                        } catch (Exception e) {
                            Log.w(TAG, "Failed to open Claude settings", e);
                        }
                    }
                }
        );
        LinearLayout.LayoutParams l1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        l1.rightMargin = dp(8);
        subRow.addView(claudeBtn, l1);

        TextView vpnBtn = makeBigButton(tr(R.string.btn_vpn_settings), COLOR_PILL_BG, COLOR_PILL_BORDER, COLOR_INK,
                new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        try {
                            startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));
                        } catch (Exception e) {
                            Log.w(TAG, "Failed to open VPN settings", e);
                        }
                    }
                });
        subRow.addView(vpnBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        actions.addView(subRow);

        bodyContainer.addView(actions);
    }

    private void registerLiveMonitors() {
        try {
            airplaneReceiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (Intent.ACTION_AIRPLANE_MODE_CHANGED.equals(intent.getAction())) {
                        boolean on = intent.getBooleanExtra("state", false);
                        appendLiveEvent(tr(on ? R.string.ev_airplane_on : R.string.ev_airplane_off));
                        scheduleRefresh(false);
                    }
                }
            };
            IntentFilter filter = new IntentFilter(Intent.ACTION_AIRPLANE_MODE_CHANGED);
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(airplaneReceiver, filter, Context.RECEIVER_EXPORTED);
            } else {
                registerReceiver(airplaneReceiver, filter);
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to register airplane mode receiver", e);
        }

        try {
            connectivityManager = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (connectivityManager != null) {
                networkCallback = new ConnectivityManager.NetworkCallback() {
                    @Override
                    public void onAvailable(final Network network) {
                        runOnUiThread(new Runnable() {
                            @Override
                            public void run() {
                                if (isFinishing() || isDestroyed()) return;
                                appendLiveEvent(tr(R.string.ev_net_connected, describeNet(network)));
                                scheduleRefresh(true);
                            }
                        });
                    }

                    @Override
                    public void onLost(Network network) {
                        runOnUiThread(new Runnable() {
                            @Override
                            public void run() {
                                if (isFinishing() || isDestroyed()) return;
                                appendLiveEvent(tr(R.string.ev_net_lost));
                                scheduleRefresh(false);
                            }
                        });
                    }
                };
                NetworkRequest req = new NetworkRequest.Builder()
                        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                        .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        .build();
                connectivityManager.registerNetworkCallback(req, networkCallback);
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to register network callback", e);
        }
    }

    private String describeNet(Network network) {
        if (connectivityManager == null) return tr(R.string.net_generic);
        try {
            NetworkCapabilities c = connectivityManager.getNetworkCapabilities(network);
            if (c == null) return tr(R.string.net_generic);
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return "VPN";
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return tr(R.string.transport_wifi);
            if (c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return tr(R.string.transport_cellular);
        } catch (Exception e) {
            Log.w(TAG, "Failed to describe network", e);
        }
        return tr(R.string.net_other);
    }

    private void appendLiveEvent(String msg) {
        String line = "[" + timeFmt.format(new Date()) + "] " + msg;
        if (!liveEvents.isEmpty() && liveEvents.get(0).endsWith("] " + msg)) return;
        liveEvents.add(0, line);
        while (liveEvents.size() > 15) liveEvents.remove(liveEvents.size() - 1);
    }

    private void copyText(String label, String text) {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText(label, text));
                Toast.makeText(this, tr(R.string.toast_copied, label), Toast.LENGTH_SHORT).show();
            }
        } catch (Exception e) {
            Log.w(TAG, "Failed to copy text to clipboard", e);
        }
    }

    private LinearLayout createCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundRect(COLOR_SURFACE, COLOR_BORDER, dp(16)));
        card.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(12);
        card.setLayoutParams(lp);
        return card;
    }

    private TextView makeSectionTitle(String text) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(COLOR_INK);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.5f);
        tv.setTypeface(Typeface.SERIF, Typeface.BOLD);
        return tv;
    }

    private TextView makeBigButton(String text, int bg, int strokeColor, int fg, View.OnClickListener listener) {
        TextView btn = new TextView(this);
        btn.setText(text);
        btn.setTextColor(fg);
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        btn.setTypeface(Typeface.DEFAULT_BOLD);
        btn.setGravity(Gravity.CENTER);
        btn.setPadding(dp(14), dp(12), dp(14), dp(12));
        btn.setBackground(roundRect(bg, strokeColor, dp(12)));
        btn.setOnClickListener(listener);
        return btn;
    }

    private GradientDrawable roundRect(int color, int strokeColor, int radiusPx) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(radiusPx);
        if (strokeColor != 0) {
            d.setStroke(dp(1), strokeColor);
        }
        return d;
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics()));
    }
}
