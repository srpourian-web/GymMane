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
    private const TOKEN_TTL = 90;

    public static function boot(): void {
        add_shortcode(self::SHORTCODE, [self::class, 'render_shortcode']);
    }

    /**
     * Render a launch form only when WordPress login and the external
     * Membership Core entitlement adapter both confirm access.
     *
     * The entitlement filter intentionally defaults to false.
     */
    public static function render_shortcode(): string {
        if (!is_user_logged_in()) {
            return '<p class="jf-gymmane-notice">برای ورود به باشگاه تمرینی ابتدا وارد حساب کاربری شوید.</p>';
        }

        $user_id = get_current_user_id();
        $user = wp_get_current_user();

        if (!apply_filters('jetforce_gymmane_has_access', false, $user_id, $user)) {
            return '<p class="jf-gymmane-notice">دسترسی فعال به GymMane برای این حساب وجود ندارد.</p>';
        }

        $settings = self::settings();
        if ($settings === null) {
            return '<p class="jf-gymmane-notice">درگاه GymMane هنوز پیکربندی نشده است.</p>';
        }

        try {
            $token = self::issue_assertion($user_id, $settings);
        } catch (Throwable $error) {
            // Never log or expose signing material or token contents.
            return '<p class="jf-gymmane-notice">در حال حاضر امکان ایجاد نشست امن وجود ندارد. دوباره تلاش کنید.</p>';
        }

        nocache_headers();
        $action = esc_url($settings['audience'] . '/auth/jetforce');

        return sprintf(
            '<form class="jf-gymmane-launch" method="post" action="%1$s">
                <input type="hidden" name="assertion" value="%2$s">
                <button type="submit" class="jf-gymmane-launch__button">ورود به GymMane</button>
            </form>',
            $action,
            esc_attr($token)
        );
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
