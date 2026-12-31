<?php
/**
 * Plugin Name: Jet Force GymMane Gateway
 * Description: Fail-closed, signed single sign-on launch bridge from Jet Force WordPress to GymMane.
 * Version: 0.1.0
 * Requires at least: 6.4
 * Requires PHP: 8.1
 * License: GPL-2.0-or-later
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class JF_GymMane_Gateway {
    private const SHORTCODE = 'jetforce_gymmane_launch';
    private const ACTION = 'jf_gymmane_launch';
    private const TOKEN_TTL = 90;

    public static function boot(): void {
        add_shortcode(self::SHORTCODE, [self::class, 'render_shortcode']);
        add_action('admin_post_' . self::ACTION, [self::class, 'handle_launch']);
        add_action('admin_post_nopriv_' . self::ACTION, [self::class, 'handle_launch']);
        add_filter('jetforce_gymmane_has_access', [self::class, 'membership_core_has_access'], 10, 3);
    }

    /**
     * Connect the gateway to the installed Jet Force Membership Core.
     * GymMane must exist as an enabled service in the specialized group.
     * The Membership Core remains the sole source of entitlement truth.
     */
    public static function membership_core_has_access($granted, $user_id, $user): bool {
        if (!class_exists('JFMC_Storage') ||
            !is_callable(['JFMC_Storage', 'find_service']) ||
            !is_callable(['JFMC_Storage', 'has_access'])) {
            return false;
        }

        try {
            $service = JFMC_Storage::find_service('gymmane');
            if (!is_array($service) ||
                empty($service['enabled']) ||
                ($service['group'] ?? '') !== 'specialized') {
                return false;
            }

            return (bool) JFMC_Storage::has_access(absint($user_id), 'gymmane');
        } catch (Throwable $error) {
            return false;
        }
    }

    /**
     * The cached page contains only a same-site launch button and nonce.
     * A fresh assertion is created only after the user clicks the button.
     */
    public static function render_shortcode(): string {
        if (!is_user_logged_in()) {
            return '<p class="jf-gymmane-notice">برای ورود به باشگاه تمرینی ابتدا وارد حساب کاربری شوید.</p>';
        }

        $user_id = get_current_user_id();
        $user = wp_get_current_user();
        if (!self::has_access($user_id, $user)) {
            return '<p class="jf-gymmane-notice">دسترسی فعال به GymMane برای این حساب وجود ندارد.</p>';
        }

        $action_url = esc_url(admin_url('admin-post.php'));
        $nonce = wp_nonce_field('jf_gymmane_launch', '_wpnonce', true, false);

        return sprintf(
            '<form class="jf-gymmane-launch" method="post" action="%1$s">
                <input type="hidden" name="action" value="%2$s">
                %3$s
                <button type="submit" class="jf-gymmane-launch__button">ورود به GymMane</button>
            </form>',
            $action_url,
            esc_attr(self::ACTION),
            $nonce
        );
    }

    public static function handle_launch(): void {
        if (!is_user_logged_in()) {
            wp_safe_redirect(wp_login_url(home_url('/')));
            exit;
        }

        check_admin_referer('jf_gymmane_launch');

        $user_id = get_current_user_id();
        $user = wp_get_current_user();
        if (!self::has_access($user_id, $user)) {
            wp_die(
                esc_html__('دسترسی فعال به GymMane برای این حساب وجود ندارد.', 'jet-force-gymmane'),
                esc_html__('عدم دسترسی', 'jet-force-gymmane'),
                ['response' => 403]
            );
        }

        $settings = self::settings();
        if ($settings === null) {
            wp_die(
                esc_html__('درگاه GymMane هنوز پیکربندی نشده است.', 'jet-force-gymmane'),
                esc_html__('خطای پیکربندی', 'jet-force-gymmane'),
                ['response' => 503]
            );
        }

        try {
            $token = self::issue_assertion($user_id, $settings);
        } catch (Throwable $error) {
            wp_die(
                esc_html__('در حال حاضر امکان ایجاد نشست امن وجود ندارد. دوباره تلاش کنید.', 'jet-force-gymmane'),
                esc_html__('خطای ورود', 'jet-force-gymmane'),
                ['response' => 503]
            );
        }

        nocache_headers();
        header('Cache-Control: no-store, private, max-age=0');
        header('Referrer-Policy: no-referrer');

        $action = esc_url($settings['audience'] . '/auth/jetforce');
        $escaped_token = esc_attr($token);

        echo '<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">';
        echo '<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex,nofollow">';
        echo '<meta name="viewport" content="width=device-width,initial-scale=1">';
        echo '<title>ورود امن به GymMane</title></head><body>';
        echo '<form id="jf-gymmane-sso" method="post" action="' . $action . '">';
        echo '<input type="hidden" name="assertion" value="' . $escaped_token . '">';
        echo '<button type="submit">ادامه به GymMane</button></form>';
        echo '<script>document.getElementById("jf-gymmane-sso").submit();</script>';
        echo '</body></html>';
        exit;
    }

    private static function has_access(int $user_id, WP_User $user): bool {
        // The Membership Core adapter must explicitly grant this entitlement.
        // Missing adapters and provider errors are denied by default.
        return (bool) apply_filters('jetforce_gymmane_has_access', false, $user_id, $user);
    }

    /**
     * Read only server-side constants. No admin setting can expose the secret.
     *
     * Required wp-config.php constants:
     * JF_GYMMANE_SECRET, JF_GYMMANE_ISSUER, JF_GYMMANE_AUDIENCE
     */
    private static function settings(): ?array {
        if (
            !defined('JF_GYMMANE_SECRET') ||
            !defined('JF_GYMMANE_ISSUER') ||
            !defined('JF_GYMMANE_AUDIENCE')
        ) {
            return null;
        }

        $secret = (string) JF_GYMMANE_SECRET;
        $issuer = rtrim((string) JF_GYMMANE_ISSUER, '/');
        $audience = rtrim((string) JF_GYMMANE_AUDIENCE, '/');

        if (strlen($secret) < 32 || !self::is_https_origin($issuer) || !self::is_https_origin($audience)) {
            return null;
        }

        return [
            'secret' => $secret,
            'issuer' => $issuer,
            'audience' => $audience,
        ];
    }

    private static function is_https_origin(string $value): bool {
        $parts = wp_parse_url($value);
        return is_array($parts)
            && ($parts['scheme'] ?? '') === 'https'
            && !empty($parts['host'])
            && empty($parts['user'])
            && empty($parts['pass'])
            && empty($parts['query'])
            && empty($parts['fragment'])
            && in_array($parts['path'] ?? '', ['', '/'], true);
    }

    /**
     * Create an HS256 assertion. The subject is an HMAC-derived opaque value,
     * not a WordPress user ID, email address, phone number, or display name.
     */
    private static function issue_assertion(int $user_id, array $settings): string {
        $now = time();
        $identity_input = $settings['issuer'] . ':' . get_current_blog_id() . ':' . $user_id;
        $subject = 'wp:' . hash_hmac('sha256', $identity_input, $settings['secret']);

        $header = [
            'alg' => 'HS256',
            'typ' => 'JWT',
        ];
        $claims = [
            'iss' => $settings['issuer'],
            'aud' => $settings['audience'],
            'sub' => $subject,
            'iat' => $now,
            'exp' => $now + self::TOKEN_TTL,
            'jti' => bin2hex(random_bytes(16)),
        ];

        $unsigned = self::base64url(wp_json_encode($header)) . '.' . self::base64url(wp_json_encode($claims));
        $signature = hash_hmac('sha256', $unsigned, $settings['secret'], true);

        return $unsigned . '.' . self::base64url($signature);
    }

    private static function base64url(string|false $value): string {
        if (!is_string($value)) {
            throw new RuntimeException('Could not encode assertion.');
        }
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}

JF_GymMane_Gateway::boot();
