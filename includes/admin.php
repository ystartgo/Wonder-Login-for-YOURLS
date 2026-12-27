<?php

// No direct call.
if ( !defined( 'YOURLS_ABSPATH' ) ) {
    die();
}

/**
 * Return this plugin's admin URL.
 *
 * @param array<string, scalar> $query Optional query arguments.
 * @return string
 */
function wl4y_admin_url( $query = array() ) {
    $url = yourls_admin_url( 'plugins.php?page=wl4y-login-security' );
    if ( !empty( $query ) ) {
        $url .= '&' . http_build_query( $query, '', '&', PHP_QUERY_RFC3986 );
    }

    return $url;
}

/**
 * Validate a submitted list of exact IPs/CIDRs.
 *
 * @param mixed $raw Raw textarea value.
 * @return array{valid: array<int, string>, invalid: array<int, string>}
 */
function wl4y_admin_parse_ip_rules( $raw ) {
    $valid   = array();
    $invalid = array();

    foreach ( wl4y_parse_list( $raw, 64 ) as $rule ) {
        if ( wl4y_is_valid_ip_rule( $rule ) ) {
            $valid[] = $rule;
        } else {
            $invalid[] = $rule;
        }
    }

    return array( 'valid' => $valid, 'invalid' => $invalid );
}

/**
 * Process an authenticated, nonce-protected admin action.
 *
 * @return array{notices: array<int, array<string, string>>, enrollment: array<string, string>|null, recovery: array<int, string>|null}
 */
function wl4y_handle_admin_post() {
    $result = array(
        'notices'    => array(),
        'enrollment' => null,
        'recovery'   => null,
    );

    if ( !isset( $_SERVER['REQUEST_METHOD'] ) || strtoupper( $_SERVER['REQUEST_METHOD'] ) !== 'POST' ) {
        return $result;
    }

    yourls_verify_nonce( 'wl4y-admin' );
    $action = isset( $_POST['wl4y_action'] ) ? (string)$_POST['wl4y_action'] : '';

    if ( $action === 'save_settings' ) {
        $trusted = wl4y_admin_parse_ip_rules( isset( $_POST['wl4y_trusted_proxies'] ) ? $_POST['wl4y_trusted_proxies'] : '' );
        $ip_black = wl4y_admin_parse_ip_rules( isset( $_POST['wl4y_ip_blacklist'] ) ? $_POST['wl4y_ip_blacklist'] : '' );
        $ip_white = wl4y_admin_parse_ip_rules( isset( $_POST['wl4y_ip_whitelist'] ) ? $_POST['wl4y_ip_whitelist'] : '' );
        $invalid  = array_merge( $trusted['invalid'], $ip_black['invalid'], $ip_white['invalid'] );

        if ( !empty( $invalid ) ) {
            $result['notices'][] = array(
                'type' => 'error',
                'text' => sprintf(
                    yourls__( 'Settings were not saved. Invalid IP/CIDR entries: %s', WL4Y_TEXTDOMAIN ),
                    implode( ', ', $invalid )
                ),
            );
            return $result;
        }

        $settings = array(
            'failure_threshold' => wl4y_clamp_int( isset( $_POST['wl4y_failure_threshold'] ) ? $_POST['wl4y_failure_threshold'] : 5, 1, 100, 5 ),
            'probe_minutes'     => wl4y_clamp_int( isset( $_POST['wl4y_probe_minutes'] ) ? $_POST['wl4y_probe_minutes'] : 15, 1, 10080, 15 ),
            'lock_minutes'      => wl4y_clamp_int( isset( $_POST['wl4y_lock_minutes'] ) ? $_POST['wl4y_lock_minutes'] : 60, 1, 525600, 60 ),
            'retention_days'    => wl4y_clamp_int( isset( $_POST['wl4y_retention_days'] ) ? $_POST['wl4y_retention_days'] : 180, 1, 3650, 180 ),
            'lock_ip'           => isset( $_POST['wl4y_lock_ip'] ),
            'lock_user'         => isset( $_POST['wl4y_lock_user'] ),
            'trusted_proxies'   => $trusted['valid'],
            'ip_blacklist'      => $ip_black['valid'],
            'ip_whitelist'      => $ip_white['valid'],
            'user_blacklist'    => wl4y_parse_list( isset( $_POST['wl4y_user_blacklist'] ) ? $_POST['wl4y_user_blacklist'] : '' ),
            'user_whitelist'    => wl4y_parse_list( isset( $_POST['wl4y_user_whitelist'] ) ? $_POST['wl4y_user_whitelist'] : '' ),
        );
        wl4y_save_settings( $settings );
        $result['notices'][] = array( 'type' => 'success', 'text' => yourls__( 'Security settings saved.', WL4Y_TEXTDOMAIN ) );
    } elseif ( $action === 'add_lock' ) {
        $type     = isset( $_POST['wl4y_lock_type'] ) && $_POST['wl4y_lock_type'] === 'user' ? 'user' : 'ip';
        $value    = wl4y_limit_string( isset( $_POST['wl4y_lock_value'] ) ? $_POST['wl4y_lock_value'] : '', 191 );
        $duration = isset( $_POST['wl4y_lock_duration'] ) ? (int)$_POST['wl4y_lock_duration'] : 0;

        if ( $value === '' || ( $type === 'ip' && filter_var( $value, FILTER_VALIDATE_IP ) === false ) ) {
            $result['notices'][] = array( 'type' => 'error', 'text' => yourls__( 'Invalid lock target. Manual IP locks accept one address only.', WL4Y_TEXTDOMAIN ) );
        } else {
            if ( $type === 'ip' ) {
                $value = wl4y_normalize_ip( $value );
            }
            $expires = $duration > 0 ? wl4y_utc_datetime( time() + ( 60 * min( $duration, 525600 ) ) ) : null;
            wl4y_upsert_lock( $type, $value, 'manual', yourls__( 'Manually locked by an administrator', WL4Y_TEXTDOMAIN ), $expires );
            $result['notices'][] = array( 'type' => 'success', 'text' => yourls__( 'Manual lock added.', WL4Y_TEXTDOMAIN ) );
        }
    } elseif ( $action === 'unlock' ) {
        $deleted = wl4y_delete_lock( isset( $_POST['wl4y_lock_id'] ) ? (int)$_POST['wl4y_lock_id'] : 0 );
        $result['notices'][] = array(
            'type' => $deleted > 0 ? 'success' : 'error',
            'text' => $deleted > 0
                ? yourls__( 'Lock removed.', WL4Y_TEXTDOMAIN )
                : yourls__( 'The lock does not exist or was already removed.', WL4Y_TEXTDOMAIN ),
        );
    } elseif ( $action === 'clear_logs' ) {
        $scope = isset( $_POST['wl4y_clear_scope'] ) && in_array( $_POST['wl4y_clear_scope'], array( 'all', 'failed', 'success' ), true )
            ? $_POST['wl4y_clear_scope']
            : 'failed';
        $count = wl4y_clear_logs( $scope );
        $result['notices'][] = array(
            'type' => 'success',
            'text' => sprintf( yourls__( 'Deleted %d login log entries.', WL4Y_TEXTDOMAIN ), $count ),
        );
    } elseif ( $action === 'purge_old_logs' ) {
        $settings = wl4y_get_settings();
        $count    = wl4y_purge_old_logs( $settings['retention_days'] );
        $result['notices'][] = array(
            'type' => 'success',
            'text' => sprintf( yourls__( 'Deleted %d log entries older than the retention period.', WL4Y_TEXTDOMAIN ), $count ),
        );
    } elseif ( $action === 'totp_start' ) {
        $username             = wl4y_limit_string( isset( $_POST['wl4y_totp_username'] ) ? $_POST['wl4y_totp_username'] : '', 191 );
        $result['enrollment'] = wl4y_start_totp_enrollment( $username );
        if ( $result['enrollment'] === false ) {
            $result['enrollment'] = null;
            $result['notices'][]  = array( 'type' => 'error', 'text' => yourls__( 'Could not create a TOTP secret. Confirm that the user exists and PHP supports Sodium or OpenSSL.', WL4Y_TEXTDOMAIN ) );
        } else {
            $result['notices'][] = array( 'type' => 'success', 'text' => yourls__( 'A temporary secret was generated. Verify it within 10 minutes. TOTP remains disabled until verification succeeds.', WL4Y_TEXTDOMAIN ) );
        }
    } elseif ( $action === 'totp_confirm' ) {
        $username           = wl4y_limit_string( isset( $_POST['wl4y_totp_username'] ) ? $_POST['wl4y_totp_username'] : '', 191 );
        $code               = isset( $_POST['wl4y_totp_code'] ) ? (string)$_POST['wl4y_totp_code'] : '';
        $result['recovery'] = wl4y_confirm_totp_enrollment( $username, $code );
        if ( $result['recovery'] === false ) {
            $result['recovery'] = null;
            $result['notices'][] = array( 'type' => 'error', 'text' => yourls__( 'The code is invalid or the temporary secret expired. TOTP was not enabled.', WL4Y_TEXTDOMAIN ) );
        } else {
            $result['notices'][] = array( 'type' => 'success', 'text' => yourls__( 'TOTP enabled. Save the recovery codes below in a secure offline location now.', WL4Y_TEXTDOMAIN ) );
        }
    } elseif ( $action === 'totp_disable' ) {
        $username = wl4y_limit_string( isset( $_POST['wl4y_totp_username'] ) ? $_POST['wl4y_totp_username'] : '', 191 );
        $disabled = wl4y_disable_totp( $username );
        $result['notices'][] = array(
            'type' => $disabled ? 'success' : 'error',
            'text' => $disabled
                ? yourls__( 'TOTP disabled for this user.', WL4Y_TEXTDOMAIN )
                : yourls__( 'TOTP is not enabled for this user.', WL4Y_TEXTDOMAIN ),
        );
    } elseif ( $action === 'totp_recovery' ) {
        $username           = wl4y_limit_string( isset( $_POST['wl4y_totp_username'] ) ? $_POST['wl4y_totp_username'] : '', 191 );
        $result['recovery'] = wl4y_regenerate_recovery_codes( $username );
        if ( $result['recovery'] === false ) {
            $result['recovery'] = null;
            $result['notices'][] = array( 'type' => 'error', 'text' => yourls__( 'TOTP is not enabled for this user.', WL4Y_TEXTDOMAIN ) );
        } else {
            $result['notices'][] = array( 'type' => 'success', 'text' => yourls__( 'Recovery codes regenerated. All previous recovery codes are now invalid.', WL4Y_TEXTDOMAIN ) );
        }
    }

    return $result;
}

/**
 * Render a nonce field shared by plugin forms.
 *
 * @return void
 */
function wl4y_admin_nonce_field() {
    yourls_nonce_field( 'wl4y-admin' );
}

/**
 * Render the plugin management page.
 *
 * @return void
 */
function wl4y_render_admin_page() {
    $post_result = wl4y_handle_admin_post();
    $settings    = wl4y_get_settings();
    $locks       = wl4y_list_active_locks();
    $totp_users  = wl4y_totp_users();
    $users       = wl4y_available_users();

    $status = isset( $_GET['wl4y_status'] ) && in_array( $_GET['wl4y_status'], array( 'all', 'failed', 'success' ), true )
        ? $_GET['wl4y_status']
        : 'all';
    $filters = array(
        'status'     => $status,
        'username'   => isset( $_GET['wl4y_log_username'] ) ? wl4y_limit_string( $_GET['wl4y_log_username'], 191 ) : '',
        'ip_address' => isset( $_GET['wl4y_log_ip'] ) ? wl4y_limit_string( $_GET['wl4y_log_ip'], 45 ) : '',
        'reason'     => isset( $_GET['wl4y_log_reason'] ) ? wl4y_limit_string( $_GET['wl4y_log_reason'], 64 ) : '',
        'date_from'  => isset( $_GET['wl4y_date_from'] ) ? wl4y_limit_string( $_GET['wl4y_date_from'], 10 ) : '',
        'date_to'    => isset( $_GET['wl4y_date_to'] ) ? wl4y_limit_string( $_GET['wl4y_date_to'], 10 ) : '',
    );
    $page       = isset( $_GET['wl4y_log_page'] ) ? max( 1, (int)$_GET['wl4y_log_page'] ) : 1;
    $per_page   = 50;
    $log_result = wl4y_query_logs( $filters, $page, $per_page );
    $pages      = max( 1, (int)ceil( $log_result['total'] / $per_page ) );

    wl4y_render_admin_styles();
    ?>
    <div class="wl4y-admin">
        <h2><?php yourls_e( 'Wonder Login Security', WL4Y_TEXTDOMAIN ); ?></h2>
        <p><?php yourls_e( 'All times are recorded in UTC. An allowlist bypasses only blocklists and locks of the same type; TOTP is always enforced.', WL4Y_TEXTDOMAIN ); ?></p>

        <?php foreach ( $post_result['notices'] as $notice ) { ?>
            <div class="wl4y-notice wl4y-notice-<?php echo wl4y_h( $notice['type'] ); ?>"><?php echo wl4y_h( $notice['text'] ); ?></div>
        <?php } ?>

        <?php if ( is_array( $post_result['enrollment'] ) ) { ?>
            <?php wl4y_render_enrollment_box( $post_result['enrollment'] ); ?>
        <?php } ?>

        <?php if ( is_array( $post_result['recovery'] ) ) { ?>
            <section class="wl4y-card wl4y-sensitive">
                <h3><?php yourls_e( 'One-time recovery codes (shown only now)', WL4Y_TEXTDOMAIN ); ?></h3>
                <p><?php yourls_e( 'Each recovery code can be used once. Store them in a password manager or another secure offline location.', WL4Y_TEXTDOMAIN ); ?></p>
                <pre><?php echo wl4y_h( implode( "\n", $post_result['recovery'] ) ); ?></pre>
            </section>
        <?php } ?>

        <div class="wl4y-grid">
            <section class="wl4y-card">
                <h3><?php yourls_e( 'Automatic lockout and logging policy', WL4Y_TEXTDOMAIN ); ?></h3>
                <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>">
                    <?php wl4y_admin_nonce_field(); ?>
                    <input type="hidden" name="wl4y_action" value="save_settings" />
                    <div class="wl4y-fields">
                        <label><?php yourls_e( 'Failed-attempt threshold', WL4Y_TEXTDOMAIN ); ?>
                            <input type="number" min="1" max="100" name="wl4y_failure_threshold" value="<?php echo (int)$settings['failure_threshold']; ?>" required />
                        </label>
                        <label><?php yourls_e( 'Detection window (minutes)', WL4Y_TEXTDOMAIN ); ?>
                            <input type="number" min="1" max="10080" name="wl4y_probe_minutes" value="<?php echo (int)$settings['probe_minutes']; ?>" required />
                        </label>
                        <label><?php yourls_e( 'Lock duration (minutes)', WL4Y_TEXTDOMAIN ); ?>
                            <input type="number" min="1" max="525600" name="wl4y_lock_minutes" value="<?php echo (int)$settings['lock_minutes']; ?>" required />
                        </label>
                        <label><?php yourls_e( 'Log retention (days)', WL4Y_TEXTDOMAIN ); ?>
                            <input type="number" min="1" max="3650" name="wl4y_retention_days" value="<?php echo (int)$settings['retention_days']; ?>" required />
                        </label>
                    </div>
                    <p>
                        <label><input type="checkbox" name="wl4y_lock_ip" value="1" <?php echo $settings['lock_ip'] ? 'checked' : ''; ?> /> <?php yourls_e( 'Automatically lock IP addresses', WL4Y_TEXTDOMAIN ); ?></label>
                        &nbsp;
                        <label><input type="checkbox" name="wl4y_lock_user" value="1" <?php echo $settings['lock_user'] ? 'checked' : ''; ?> /> <?php yourls_e( 'Automatically lock users', WL4Y_TEXTDOMAIN ); ?></label>
                    </p>
                    <div class="wl4y-list-grid">
                        <?php wl4y_render_list_field( 'wl4y_trusted_proxies', yourls__( 'Trusted proxy IP/CIDR', WL4Y_TEXTDOMAIN ), $settings['trusted_proxies'], yourls__( 'X-Forwarded-For is read only when the direct source matches this list.', WL4Y_TEXTDOMAIN ) ); ?>
                        <?php wl4y_render_list_field( 'wl4y_ip_blacklist', yourls__( 'IP blocklist (CIDR supported)', WL4Y_TEXTDOMAIN ), $settings['ip_blacklist'] ); ?>
                        <?php wl4y_render_list_field( 'wl4y_ip_whitelist', yourls__( 'IP allowlist (CIDR supported)', WL4Y_TEXTDOMAIN ), $settings['ip_whitelist'] ); ?>
                        <?php wl4y_render_list_field( 'wl4y_user_blacklist', yourls__( 'User blocklist', WL4Y_TEXTDOMAIN ), $settings['user_blacklist'] ); ?>
                        <?php wl4y_render_list_field( 'wl4y_user_whitelist', yourls__( 'User allowlist', WL4Y_TEXTDOMAIN ), $settings['user_whitelist'] ); ?>
                    </div>
                    <p><button type="submit" class="button primary"><?php yourls_e( 'Save security settings', WL4Y_TEXTDOMAIN ); ?></button></p>
                </form>
            </section>

            <section class="wl4y-card">
                <h3><?php yourls_e( 'Manual lock', WL4Y_TEXTDOMAIN ); ?></h3>
                <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>" class="wl4y-inline-form">
                    <?php wl4y_admin_nonce_field(); ?>
                    <input type="hidden" name="wl4y_action" value="add_lock" />
                    <label><?php yourls_e( 'Type', WL4Y_TEXTDOMAIN ); ?>
                        <select name="wl4y_lock_type"><option value="ip">IP</option><option value="user"><?php yourls_e( 'User', WL4Y_TEXTDOMAIN ); ?></option></select>
                    </label>
                    <label><?php yourls_e( 'Target', WL4Y_TEXTDOMAIN ); ?><input type="text" name="wl4y_lock_value" required /></label>
                    <label><?php yourls_e( 'Minutes (0 = permanent)', WL4Y_TEXTDOMAIN ); ?><input type="number" min="0" max="525600" name="wl4y_lock_duration" value="60" /></label>
                    <button type="submit" class="button"><?php yourls_e( 'Add lock', WL4Y_TEXTDOMAIN ); ?></button>
                </form>

                <h3><?php yourls_e( 'Current locks', WL4Y_TEXTDOMAIN ); ?> <span class="wl4y-count"><?php echo count( $locks ); ?></span></h3>
                <div class="wl4y-table-wrap">
                    <table class="wl4y-table">
                        <thead><tr><th><?php yourls_e( 'Type', WL4Y_TEXTDOMAIN ); ?></th><th><?php yourls_e( 'Target', WL4Y_TEXTDOMAIN ); ?></th><th><?php yourls_e( 'Source', WL4Y_TEXTDOMAIN ); ?></th><th><?php yourls_e( 'Expires', WL4Y_TEXTDOMAIN ); ?></th><th></th></tr></thead>
                        <tbody>
                        <?php if ( empty( $locks ) ) { ?>
                            <tr><td colspan="5"><?php yourls_e( 'No active locks.', WL4Y_TEXTDOMAIN ); ?></td></tr>
                        <?php } ?>
                        <?php foreach ( $locks as $lock ) { ?>
                            <tr>
                                <td><?php echo wl4y_h( $lock->lock_type ); ?></td>
                                <td><code><?php echo wl4y_h( $lock->lock_value ); ?></code></td>
                                <td><?php echo wl4y_h( $lock->source ); ?></td>
                                <td><?php echo $lock->expires_at ? wl4y_h( $lock->expires_at ) : yourls__( 'Permanent', WL4Y_TEXTDOMAIN ); ?></td>
                                <td>
                                    <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>">
                                        <?php wl4y_admin_nonce_field(); ?>
                                        <input type="hidden" name="wl4y_action" value="unlock" />
                                        <input type="hidden" name="wl4y_lock_id" value="<?php echo (int)$lock->id; ?>" />
                                        <button type="submit" class="button"><?php yourls_e( 'Unlock', WL4Y_TEXTDOMAIN ); ?></button>
                                    </form>
                                </td>
                            </tr>
                        <?php } ?>
                        </tbody>
                    </table>
                </div>
            </section>
        </div>

        <?php wl4y_render_totp_section( $users, $totp_users ); ?>
        <?php wl4y_render_log_section( $filters, $log_result, $page, $pages ); ?>
    </div>
    <?php
}

/**
 * Render a textarea-backed list setting.
 *
 * @param string             $name Form name.
 * @param string             $label Label.
 * @param array<int, string> $values Current values.
 * @param string             $help Optional help text.
 * @return void
 */
function wl4y_render_list_field( $name, $label, $values, $help = '' ) {
    ?>
    <label class="wl4y-list-field"><span><?php echo wl4y_h( $label ); ?></span>
        <textarea name="<?php echo wl4y_h( $name ); ?>" rows="4" placeholder="<?php yourls_e( 'One entry per line', WL4Y_TEXTDOMAIN ); ?>"><?php echo wl4y_h( implode( "\n", $values ) ); ?></textarea>
        <?php if ( $help !== '' ) { ?><small><?php echo wl4y_h( $help ); ?></small><?php } ?>
    </label>
    <?php
}

/**
 * Render pending TOTP setup details.
 *
 * @param array<string, string> $enrollment Enrollment details.
 * @return void
 */
function wl4y_render_enrollment_box( $enrollment ) {
    $qr_lib_url = yourls_plugin_url( WL4Y_PLUGIN_DIR ) . '/vendor/qr-code-styling/qr-code-styling.js?v=1.9.2';
    ?>
    <section class="wl4y-card wl4y-sensitive">
        <h3><?php echo wl4y_h( sprintf( yourls__( 'Verify TOTP for %s', WL4Y_TEXTDOMAIN ), $enrollment['username'] ) ); ?></h3>
        <div class="wl4y-enroll-grid">
            <div class="wl4y-qr-wrap">
                <div id="wl4y-totp-qr" class="wl4y-qr" data-uri="<?php echo wl4y_h( $enrollment['uri'] ); ?>"></div>
            </div>
            <div>
                <ol>
                    <li><?php yourls_e( 'In your authenticator, choose manual key entry and select the time-based type.', WL4Y_TEXTDOMAIN ); ?></li>
                    <li><?php yourls_e( 'Enter the secret below, or open the link on a device that supports otpauth links.', WL4Y_TEXTDOMAIN ); ?></li>
                    <li><?php yourls_e( 'Submit the current six-digit code shown by the authenticator.', WL4Y_TEXTDOMAIN ); ?></li>
                </ol>
                <p><strong><?php yourls_e( 'Secret:', WL4Y_TEXTDOMAIN ); ?></strong> <code class="wl4y-secret"><?php echo wl4y_h( $enrollment['secret'] ); ?></code></p>
                <p><a href="<?php echo wl4y_h( $enrollment['uri'] ); ?>"><?php yourls_e( 'Open the otpauth link in an authenticator', WL4Y_TEXTDOMAIN ); ?></a></p>
            </div>
        </div>
        <script src="<?php echo wl4y_h( $qr_lib_url ); ?>"></script>
        <script>
        (function() {
            var el = document.getElementById('wl4y-totp-qr');
            if (!el || typeof window.QRCodeStyling !== 'function') return;
            var uri = el.getAttribute('data-uri');
            if (!uri) return;
            var qr = new window.QRCodeStyling({
                width: 200,
                height: 200,
                type: 'svg',
                data: uri,
                margin: 8,
                qrOptions: { errorCorrectionLevel: 'M' },
                dotsOptions: { color: '#000000', type: 'square' },
                backgroundOptions: { color: '#ffffff' }
            });
            qr.append(el);
        })();
        </script>
        <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>" class="wl4y-inline-form">
            <?php wl4y_admin_nonce_field(); ?>
            <input type="hidden" name="wl4y_action" value="totp_confirm" />
            <input type="hidden" name="wl4y_totp_username" value="<?php echo wl4y_h( $enrollment['username'] ); ?>" />
            <label><?php yourls_e( 'Current six-digit code', WL4Y_TEXTDOMAIN ); ?><input type="text" name="wl4y_totp_code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required /></label>
            <button type="submit" class="button primary"><?php yourls_e( 'Verify and enable', WL4Y_TEXTDOMAIN ); ?></button>
        </form>
        <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>" class="wl4y-inline-form wl4y-mt">
            <?php wl4y_admin_nonce_field(); ?>
            <input type="hidden" name="wl4y_action" value="totp_start" />
            <input type="hidden" name="wl4y_totp_username" value="<?php echo wl4y_h( $enrollment['username'] ); ?>" />
            <button type="submit" class="button"><?php yourls_e( 'Generate or replace TOTP secret', WL4Y_TEXTDOMAIN ); ?></button>
        </form>
    </section>
    <?php
}

/**
 * Render per-user TOTP controls.
 *
 * @param array<int, string>                  $users YOURLS users.
 * @param array<string, array<string, mixed>> $totp_users Enabled records.
 * @return void
 */
function wl4y_render_totp_section( $users, $totp_users ) {
    ?>
    <section class="wl4y-card">
        <h3><?php yourls_e( 'TOTP two-factor authentication', WL4Y_TEXTDOMAIN ); ?></h3>
        <p><?php yourls_e( 'TOTP applies only to web username/password login; YOURLS API signature authentication is unchanged. Secrets are encrypted with a key derived from the site Cookie Key.', WL4Y_TEXTDOMAIN ); ?></p>
        <?php if ( empty( $users ) ) { ?>
            <div class="wl4y-notice wl4y-notice-error"><?php yourls_e( 'No configurable YOURLS users were found.', WL4Y_TEXTDOMAIN ); ?></div>
        <?php } else { ?>
            <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>" class="wl4y-inline-form">
                <?php wl4y_admin_nonce_field(); ?>
                <input type="hidden" name="wl4y_action" value="totp_start" />
                <label><?php yourls_e( 'User', WL4Y_TEXTDOMAIN ); ?>
                    <select name="wl4y_totp_username">
                        <?php foreach ( $users as $username ) { ?><option value="<?php echo wl4y_h( $username ); ?>"><?php echo wl4y_h( $username ); ?></option><?php } ?>
                    </select>
                </label>
                <button type="submit" class="button primary"><?php yourls_e( 'Generate or replace TOTP secret', WL4Y_TEXTDOMAIN ); ?></button>
            </form>
        <?php } ?>

        <div class="wl4y-table-wrap">
            <table class="wl4y-table">
                <thead><tr><th><?php yourls_e( 'User', WL4Y_TEXTDOMAIN ); ?></th><th><?php yourls_e( 'Enabled at (UTC)', WL4Y_TEXTDOMAIN ); ?></th><th><?php yourls_e( 'Recovery codes remaining', WL4Y_TEXTDOMAIN ); ?></th><th><?php yourls_e( 'Actions', WL4Y_TEXTDOMAIN ); ?></th></tr></thead>
                <tbody>
                <?php if ( empty( $totp_users ) ) { ?><tr><td colspan="4"><?php yourls_e( 'TOTP is not enabled for any user.', WL4Y_TEXTDOMAIN ); ?></td></tr><?php } ?>
                <?php foreach ( $totp_users as $username => $record ) { ?>
                    <tr>
                        <td><?php echo wl4y_h( $username ); ?></td>
                        <td><?php echo wl4y_h( isset( $record['enabled_at'] ) ? $record['enabled_at'] : '' ); ?></td>
                        <td><?php echo isset( $record['recovery_codes'] ) && is_array( $record['recovery_codes'] ) ? count( $record['recovery_codes'] ) : 0; ?></td>
                        <td class="wl4y-actions">
                            <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>">
                                <?php wl4y_admin_nonce_field(); ?><input type="hidden" name="wl4y_action" value="totp_start" /><input type="hidden" name="wl4y_totp_username" value="<?php echo wl4y_h( $username ); ?>" />
                                <button type="submit" class="button"><?php yourls_e( 'Replace secret', WL4Y_TEXTDOMAIN ); ?></button>
                            </form>
                            <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>">
                                <?php wl4y_admin_nonce_field(); ?><input type="hidden" name="wl4y_action" value="totp_recovery" /><input type="hidden" name="wl4y_totp_username" value="<?php echo wl4y_h( $username ); ?>" />
                                <button type="submit" class="button"><?php yourls_e( 'Reset recovery codes', WL4Y_TEXTDOMAIN ); ?></button>
                            </form>
                            <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>" onsubmit="return confirm('<?php echo wl4y_h( yourls__( 'Disable TOTP for this user?', WL4Y_TEXTDOMAIN ) ); ?>');">
                                <?php wl4y_admin_nonce_field(); ?><input type="hidden" name="wl4y_action" value="totp_disable" /><input type="hidden" name="wl4y_totp_username" value="<?php echo wl4y_h( $username ); ?>" />
                                <button type="submit" class="button delete"><?php yourls_e( 'Disable TOTP', WL4Y_TEXTDOMAIN ); ?></button>
                            </form>
                        </td>
                    </tr>
                <?php } ?>
                </tbody>
            </table>
        </div>
    </section>
    <?php
}

/**
 * Render login filters, table, pagination, and cleanup controls.
 *
 * @param array<string, mixed>                     $filters Active filters.
 * @param array{rows: array<int, object>, total:int} $log_result Query result.
 * @param int                                      $page Current page.
 * @param int                                      $pages Total pages.
 * @return void
 */
function wl4y_render_log_section( $filters, $log_result, $page, $pages ) {
    $reasons = wl4y_reason_labels();
    ?>
    <section class="wl4y-card">
        <h3><?php yourls_e( 'Login log', WL4Y_TEXTDOMAIN ); ?> <span class="wl4y-count"><?php echo (int)$log_result['total']; ?></span></h3>
        <form method="get" action="<?php echo wl4y_h( yourls_admin_url( 'plugins.php' ) ); ?>" class="wl4y-filter-form">
            <input type="hidden" name="page" value="wl4y-login-security" />
            <label><?php yourls_e( 'Result', WL4Y_TEXTDOMAIN ); ?>
                <select name="wl4y_status">
                    <option value="all" <?php echo $filters['status'] === 'all' ? 'selected' : ''; ?>><?php yourls_e( 'All', WL4Y_TEXTDOMAIN ); ?></option>
                    <option value="failed" <?php echo $filters['status'] === 'failed' ? 'selected' : ''; ?>><?php yourls_e( 'Failed only', WL4Y_TEXTDOMAIN ); ?></option>
                    <option value="success" <?php echo $filters['status'] === 'success' ? 'selected' : ''; ?>><?php yourls_e( 'Successful only', WL4Y_TEXTDOMAIN ); ?></option>
                </select>
            </label>
            <label><?php yourls_e( 'User (exact)', WL4Y_TEXTDOMAIN ); ?><input type="text" name="wl4y_log_username" value="<?php echo wl4y_h( $filters['username'] ); ?>" /></label>
            <label><?php yourls_e( 'IP (exact)', WL4Y_TEXTDOMAIN ); ?><input type="text" name="wl4y_log_ip" value="<?php echo wl4y_h( $filters['ip_address'] ); ?>" /></label>
            <label><?php yourls_e( 'Reason', WL4Y_TEXTDOMAIN ); ?>
                <select name="wl4y_log_reason"><option value=""><?php yourls_e( 'All', WL4Y_TEXTDOMAIN ); ?></option>
                    <?php foreach ( $reasons as $reason => $label ) { ?><option value="<?php echo wl4y_h( $reason ); ?>" <?php echo $filters['reason'] === $reason ? 'selected' : ''; ?>><?php echo wl4y_h( $label ); ?></option><?php } ?>
                </select>
            </label>
            <label><?php yourls_e( 'From date', WL4Y_TEXTDOMAIN ); ?><input type="date" name="wl4y_date_from" value="<?php echo wl4y_h( $filters['date_from'] ); ?>" /></label>
            <label><?php yourls_e( 'To date', WL4Y_TEXTDOMAIN ); ?><input type="date" name="wl4y_date_to" value="<?php echo wl4y_h( $filters['date_to'] ); ?>" /></label>
            <button type="submit" class="button"><?php yourls_e( 'Filter', WL4Y_TEXTDOMAIN ); ?></button>
            <a class="button" href="<?php echo wl4y_h( wl4y_admin_url() ); ?>"><?php yourls_e( 'Reset', WL4Y_TEXTDOMAIN ); ?></a>
        </form>

        <div class="wl4y-table-wrap">
            <table class="wl4y-table">
                <thead><tr><th><?php yourls_e( 'Time (UTC)', WL4Y_TEXTDOMAIN ); ?></th><th><?php yourls_e( 'Result', WL4Y_TEXTDOMAIN ); ?></th><th><?php yourls_e( 'User', WL4Y_TEXTDOMAIN ); ?></th><th>IP</th><th><?php yourls_e( 'Reason', WL4Y_TEXTDOMAIN ); ?></th><th><?php yourls_e( 'Method', WL4Y_TEXTDOMAIN ); ?></th><th>User-Agent</th></tr></thead>
                <tbody>
                <?php if ( empty( $log_result['rows'] ) ) { ?><tr><td colspan="7"><?php yourls_e( 'No matching log entries.', WL4Y_TEXTDOMAIN ); ?></td></tr><?php } ?>
                <?php foreach ( $log_result['rows'] as $row ) { ?>
                    <tr>
                        <td><?php echo wl4y_h( $row->created_at ); ?></td>
                        <td><span class="wl4y-status wl4y-status-<?php echo $row->success ? 'success' : 'failed'; ?>"><?php echo $row->success ? yourls__( 'Success', WL4Y_TEXTDOMAIN ) : yourls__( 'Failed', WL4Y_TEXTDOMAIN ); ?></span></td>
                        <td><?php echo wl4y_h( $row->username ); ?></td>
                        <td><code><?php echo wl4y_h( $row->ip_address ); ?></code></td>
                        <td><?php echo wl4y_h( isset( $reasons[ $row->reason ] ) ? $reasons[ $row->reason ] : $row->reason ); ?></td>
                        <td><?php echo wl4y_h( $row->auth_method ); ?></td>
                        <td class="wl4y-agent" title="<?php echo wl4y_h( $row->user_agent ); ?>"><?php echo wl4y_h( $row->user_agent ); ?></td>
                    </tr>
                <?php } ?>
                </tbody>
            </table>
        </div>

        <?php if ( $pages > 1 ) { ?>
            <nav class="wl4y-pagination">
                <?php if ( $page > 1 ) { ?><a class="button" href="<?php echo wl4y_h( wl4y_log_page_url( $filters, $page - 1 ) ); ?>">&larr; <?php yourls_e( 'Previous', WL4Y_TEXTDOMAIN ); ?></a><?php } ?>
                <span><?php echo wl4y_h( sprintf( yourls__( 'Page %1$d of %2$d', WL4Y_TEXTDOMAIN ), $page, $pages ) ); ?></span>
                <?php if ( $page < $pages ) { ?><a class="button" href="<?php echo wl4y_h( wl4y_log_page_url( $filters, $page + 1 ) ); ?>"><?php yourls_e( 'Next', WL4Y_TEXTDOMAIN ); ?> &rarr;</a><?php } ?>
            </nav>
        <?php } ?>

        <div class="wl4y-cleanup">
            <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>" onsubmit="return confirm('<?php echo wl4y_h( yourls__( 'Delete the selected logs? This cannot be undone.', WL4Y_TEXTDOMAIN ) ); ?>');">
                <?php wl4y_admin_nonce_field(); ?><input type="hidden" name="wl4y_action" value="clear_logs" />
                <select name="wl4y_clear_scope"><option value="failed"><?php yourls_e( 'Failed logs', WL4Y_TEXTDOMAIN ); ?></option><option value="success"><?php yourls_e( 'Successful logs', WL4Y_TEXTDOMAIN ); ?></option><option value="all"><?php yourls_e( 'All logs', WL4Y_TEXTDOMAIN ); ?></option></select>
                <button type="submit" class="button delete"><?php yourls_e( 'Delete', WL4Y_TEXTDOMAIN ); ?></button>
            </form>
            <form method="post" action="<?php echo wl4y_h( wl4y_admin_url() ); ?>">
                <?php wl4y_admin_nonce_field(); ?><input type="hidden" name="wl4y_action" value="purge_old_logs" />
                <button type="submit" class="button"><?php yourls_e( 'Run retention cleanup now', WL4Y_TEXTDOMAIN ); ?></button>
            </form>
        </div>
    </section>
    <?php
}

/**
 * Build a pagination URL while preserving log filters.
 *
 * @param array<string, mixed> $filters Filters.
 * @param int                  $page Page number.
 * @return string
 */
function wl4y_log_page_url( $filters, $page ) {
    return wl4y_admin_url(
        array(
            'wl4y_status'       => $filters['status'],
            'wl4y_log_username' => $filters['username'],
            'wl4y_log_ip'       => $filters['ip_address'],
            'wl4y_log_reason'   => $filters['reason'],
            'wl4y_date_from'    => $filters['date_from'],
            'wl4y_date_to'      => $filters['date_to'],
            'wl4y_log_page'     => max( 1, (int)$page ),
        )
    );
}

/**
 * Render compact, plugin-scoped admin styles.
 *
 * @return void
 */
function wl4y_render_admin_styles() {
    ?>
    <style>
        .wl4y-admin { max-width: 1500px; }
        .wl4y-grid { display: grid; grid-template-columns: minmax(0, 1.25fr) minmax(360px, .75fr); gap: 18px; }
        .wl4y-card { background: #fff; border: 1px solid #d7d7d7; border-radius: 6px; margin: 18px 0; padding: 18px; box-shadow: 0 1px 2px rgba(0,0,0,.04); }
        .wl4y-card h3 { margin-top: 0; }
        .wl4y-fields, .wl4y-list-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
        .wl4y-fields label, .wl4y-list-field { display: flex; flex-direction: column; gap: 5px; }
        .wl4y-fields input, .wl4y-list-field textarea { box-sizing: border-box; width: 100%; }
        .wl4y-list-field small { color: #666; }
        .wl4y-inline-form, .wl4y-filter-form, .wl4y-cleanup, .wl4y-actions, .wl4y-pagination { display: flex; align-items: end; flex-wrap: wrap; gap: 10px; }
        .wl4y-inline-form label, .wl4y-filter-form label { display: flex; flex-direction: column; gap: 4px; }
        .wl4y-table-wrap { overflow-x: auto; margin-top: 14px; }
        .wl4y-table { border-collapse: collapse; width: 100%; }
        .wl4y-table th, .wl4y-table td { border-bottom: 1px solid #e5e5e5; padding: 8px; text-align: left; vertical-align: top; }
        .wl4y-table th { background: #f7f7f7; white-space: nowrap; }
        .wl4y-agent { max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .wl4y-notice { border-left: 4px solid #777; margin: 12px 0; padding: 10px 12px; background: #fff; }
        .wl4y-notice-success { border-color: #2e8540; }
        .wl4y-notice-error { border-color: #c62828; }
        .wl4y-sensitive { border-color: #d39e00; background: #fffdf4; }
        .wl4y-sensitive pre { background: #222; color: #fff; padding: 12px; user-select: all; }
        .wl4y-secret { font-size: 1.1em; user-select: all; word-break: break-all; }
        .wl4y-enroll-grid { display: flex; flex-wrap: wrap; align-items: center; gap: 18px; margin: 12px 0; }
        .wl4y-qr-wrap { background: #fff; border: 1px solid #d7d7d7; border-radius: 6px; padding: 6px; line-height: 0; }
        .wl4y-qr { width: 200px; height: 200px; }
        .wl4y-mt { margin-top: 10px; }
        .wl4y-status { border-radius: 999px; color: #fff; display: inline-block; font-size: .85em; padding: 2px 8px; }
        .wl4y-status-success { background: #2e8540; }
        .wl4y-status-failed { background: #c62828; }
        .wl4y-count { background: #e9ecef; border-radius: 999px; font-size: .75em; padding: 2px 8px; }
        .wl4y-pagination { justify-content: center; margin: 14px 0; }
        .wl4y-cleanup { justify-content: flex-end; margin-top: 14px; }
        @media (max-width: 900px) { .wl4y-grid, .wl4y-fields, .wl4y-list-grid { grid-template-columns: 1fr; } }
    </style>
    <?php
}
