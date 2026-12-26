<?php
/**
 * @file
 * HybridAuth module pages.
 */

/**
 * Page callback for the HybridAuth endpoint.
 *
 * @see hybridauth_menu()
 */
function hybridauth_endpoint() {
  global $user;

  // Make sure the session is started, HybridAuth library needs it.
  hybridauth_session_start();
  $request = _hybridauth_endpoint_request();
  // The v3 OAuth 2 adapter reads the body for POST and the query for GET.
  $query = backdrop_get_query_parameters();
  $callback_request = $_SERVER['REQUEST_METHOD'] === 'POST' ? $_POST : $query;
  $v3_provider = _hybridauth_callback_provider($callback_request, $query);
  if (!empty($request['hauth_start']) && is_string($request['hauth_start'])) {
    foreach (array_keys($request) as $key) {
      if ($key === 'code' || $key === 'state' || strpos($key, 'openid_') === 0 || strpos($key, 'oauth_') === 0) {
        watchdog('hybridauth', 'Refused a provider start request containing callback parameters.', array(), WATCHDOG_WARNING);
        return MENU_ACCESS_DENIED;
      }
    }
    // The library redirects to the provider and exits, so the state is added
    // to its redirect on shutdown.
    backdrop_register_shutdown_function('_hybridauth_endpoint_add_state', trim(strip_tags($request['hauth_start'])));
  }
  elseif (!empty($request['hauth_done'])) {
    if (!is_string($request['hauth_done']) ||
        ($v3_provider && strcasecmp(trim(strip_tags($request['hauth_done'])), $v3_provider) !== 0)) {
      watchdog('hybridauth', 'Refused a provider response with an invalid provider.', array(), WATCHDOG_WARNING);
      return MENU_ACCESS_DENIED;
    }
    $provider_id = trim(strip_tags($request['hauth_done']));
    $legacy_openid = !empty($request['openid_mode']) && empty($request['code']) &&
      empty($request['oauth_token']) && empty($request['denied']) && empty($request['error']) &&
      isset($_SESSION['hybridauth_pending'][$provider_id]['uid']) &&
      !isset($_SESSION['hybridauth_pending'][$provider_id]['openid_token']) &&
      (int) $_SESSION['hybridauth_pending'][$provider_id]['uid'] === (int) $user->uid;
    if (!$v3_provider && ((!empty($_SESSION['hybridauth_pending']) && !$legacy_openid) || !_hybridauth_endpoint_state_is_valid($request))) {
      watchdog('hybridauth', 'Refused a @provider response without a valid state.', array('@provider' => $request['hauth_done']), WATCHDOG_WARNING);
      backdrop_set_message(t('There was an error processing your request.'), 'error');
      _hybridauth_window_close(FALSE);
    }
  }

  if (!empty($request['hauth_start']) && is_string($request['hauth_start'])) {
    $provider_id = trim(strip_tags($request['hauth_start']));
  }
  elseif ($v3_provider) {
    $provider_id = $v3_provider;
    _hybridauth_pending_clear($provider_id);
  }
  elseif (!empty($request['hauth_done']) && is_string($request['hauth_done'])) {
    $provider_id = trim(strip_tags($request['hauth_done']));
  }
  else {
    if (!empty($request['error']) && is_string($request['error']) &&
        empty($request['code']) && empty($request['oauth_token']) &&
        empty($request['openid_mode']) && !empty($_SESSION['hybridauth_pending'])) {
      backdrop_set_message(t('There was an error processing your request.'), 'error');
      _hybridauth_window_close(FALSE);
    }
    watchdog('hybridauth', 'Refused a provider response without a matching pending login.', array(), WATCHDOG_WARNING);
    return MENU_ACCESS_DENIED;
  }

  // HybridAuth v3 does not dispatch endpoint requests just by loading its
  // autoloader. Authenticate here so the provider can start or finish its flow.
  $hybridauth = hybridauth_get_instance();
  return _hybridauth_window_auth($hybridauth, $provider_id);
}

/**
 * Returns the endpoint request parameters as HybridAuth v3 reads them.
 */
function _hybridauth_endpoint_request() {
  // $_REQUEST also holds cookies when PHP has no request_order setting.
  $request = $_POST + backdrop_get_query_parameters();
  if (isset($_SERVER['QUERY_STRING']) && strrpos($_SERVER['QUERY_STRING'], '?')) {
    parse_str(str_replace('?', '&', $_SERVER['QUERY_STRING']), $request);
  }
  return $request;
}

/**
 * Resolves a v3 callback to the matching pending provider in this session.
 */
function _hybridauth_callback_provider(array $request, array $query = array()) {
  global $user;

  $pending = isset($_SESSION['hybridauth_pending']) ? $_SESSION['hybridauth_pending'] : array();
  $storage = isset($_SESSION['HYBRIDAUTH::STORAGE']) ? $_SESSION['HYBRIDAUTH::STORAGE'] : array();
  $matches = array();
  foreach ($pending as $provider_id => $attempt) {
    if (!isset($attempt['uid'], $attempt['storage_id']) || (int) $attempt['uid'] !== (int) $user->uid) {
      continue;
    }
    $prefix = strtolower($attempt['storage_id']) . '.';
    if (isset($attempt['openid_token'], $query['ha_openid'], $request['openid_mode']) &&
        is_string($attempt['openid_token']) && is_string($query['ha_openid']) &&
        is_string($request['openid_mode']) &&
        hash_equals($attempt['openid_token'], $query['ha_openid']) &&
        empty($request['code']) && empty($request['oauth_token']) && empty($request['denied']) &&
        ($request['openid_mode'] === 'cancel' ||
         ($request['openid_mode'] === 'id_res' && _hybridauth_openid_return_is_bound($request, $query['ha_openid'])))) {
      $matches[] = $provider_id;
    }
    elseif ((!empty($request['code']) && is_string($request['code']) ||
         !empty($request['error']) && is_string($request['error'])) &&
        isset($request['state'], $storage[$prefix . 'authorization_state']) &&
        is_string($request['state']) && $request['state'] !== '' &&
        is_string($storage[$prefix . 'authorization_state']) &&
        hash_equals($storage[$prefix . 'authorization_state'], $request['state'])) {
      $matches[] = $provider_id;
    }
    elseif (isset($storage[$prefix . 'request_token']) && is_string($storage[$prefix . 'request_token'])) {
      $token = isset($request['oauth_token']) ? $request['oauth_token'] : (isset($request['denied']) ? $request['denied'] : NULL);
      if (is_string($token) && $token !== '' && hash_equals($storage[$prefix . 'request_token'], $token)) {
        $matches[] = $provider_id;
      }
    }
  }

  return count($matches) === 1 ? reset($matches) : FALSE;
}

/**
 * Checks that an OpenID assertion signs the session-bound return URL.
 */
function _hybridauth_openid_return_is_bound(array $request, $token) {
  if (empty($request['openid_return_to']) || !is_string($request['openid_return_to']) ||
      empty($request['openid_signed']) || !is_string($request['openid_signed']) ||
      !in_array('return_to', explode(',', $request['openid_signed']), TRUE)) {
    return FALSE;
  }
  $query = parse_url($request['openid_return_to'], PHP_URL_QUERY);
  if (!is_string($query)) {
    return FALSE;
  }
  parse_str($query, $parameters);
  return isset($parameters['ha_openid']) && is_string($parameters['ha_openid']) &&
    hash_equals($token, $parameters['ha_openid']);
}

/**
 * Removes a pending provider without leaving an empty session entry.
 */
function _hybridauth_pending_clear($provider_id) {
  unset($_SESSION['hybridauth_pending'][$provider_id]);
  if (empty($_SESSION['hybridauth_pending'])) {
    unset($_SESSION['hybridauth_pending']);
  }
}

/**
 * Returns the OAuth 2 state for a provider in this session.
 *
 * @param string $provider_id
 *   The provider ID, normalized the way the library does.
 *
 * @return string
 *   The state.
 */
function _hybridauth_endpoint_state($provider_id) {
  return backdrop_get_token('hybridauth_state:' . $provider_id);
}

/**
 * Checks that a provider response carries a state issued to this session.
 *
 * OAuth 1 responses cannot carry it and are bound to the session by the
 * library, so without a state only their parameters are accepted. OpenID
 * responses carry it in the return URL, which the provider signs.
 *
 * @param array $request
 *   The request parameters as returned by _hybridauth_endpoint_request().
 *
 * @return bool
 *   TRUE if the library may process the response.
 */
function _hybridauth_endpoint_state_is_valid(array $request) {
  if (!is_string($request['hauth_done'])) {
    return FALSE;
  }
  $provider_id = trim(strip_tags($request['hauth_done']));
  if (isset($request['state']) && is_string($request['state'])) {
    if ($request['state'] === _hybridauth_endpoint_state($provider_id)) {
      return TRUE;
    }
    // A state set by the provider class is accepted once.
    if (isset($_SESSION['hybridauth_state'][$provider_id]) && $request['state'] === $_SESSION['hybridauth_state'][$provider_id]) {
      unset($_SESSION['hybridauth_state'][$provider_id]);
      return TRUE;
    }
  }
  $allowed = array('q', 'hauth_done', 'oauth_token', 'oauth_verifier', 'authorize', 'denied', 'error', 'error_code', 'error_description', 'error_reason', 'error_uri');
  foreach (array_keys($_GET + $_POST + $request) as $key) {
    $key = (string) $key;
    if (!in_array($key, $allowed, TRUE)) {
      return FALSE;
    }
  }
  return TRUE;
}

/**
 * Shutdown callback: binds the redirect to the provider to the session.
 *
 * An OAuth 2 state set by the provider class is kept, as some classes check it,
 * and is recorded in the session. Otherwise the session state is added to the
 * OAuth 2 request, or to the return URL when the provider passes it in another
 * parameter (OpenID, LastFM, Draugiem). OAuth 1 requests are left alone.
 *
 * @param string $provider_id
 *   The provider ID, normalized the way the library does.
 */
function _hybridauth_endpoint_add_state($provider_id) {
  foreach (headers_list() as $header) {
    if (stripos($header, 'Location:') !== 0) {
      continue;
    }
    list($url, $fragment) = explode('#', trim(substr($header, 9)), 2) + array(1 => NULL);
    list($path, $query) = explode('?', $url, 2) + array(1 => '');
    $parts = array();
    foreach (explode('&', $query) as $part) {
      list($name, $value) = explode('=', $part, 2) + array(1 => '');
      $parts[] = array(urldecode($name), urldecode($value), $part);
    }
    $state = _hybridauth_endpoint_state($provider_id);
    $names = array();
    foreach ($parts as $part) {
      $names[$part[0]] = $part[1];
    }

    if (isset($names['response_type']) || isset($names['redirect_uri'])) {
      if (isset($names['state']) && $names['state'] !== '') {
        if (headers_sent()) {
          break;
        }
        // The library has already closed the session.
        session_start();
        $_SESSION['hybridauth_state'][$provider_id] = $names['state'];
        session_write_close();
        return;
      }
      $rebuilt = array();
      foreach ($parts as $part) {
        if ($part[0] !== 'state') {
          $rebuilt[] = $part[2];
        }
      }
      $rebuilt[] = 'state=' . rawurlencode($state);
    }
    elseif (isset($names['openid.return_to'])) {
      // The state goes right after hauth_done, ahead of the openid.claimed_id
      // that OpenID 1 adds, as LightOpenID puts that last when it validates.
      $rebuilt = array();
      $found = FALSE;
      foreach ($parts as $part) {
        if (!$found && $part[0] === 'openid.return_to') {
          $return_url = preg_replace('/([?&]hauth[._]done=[^&#]*)/', '$1&state=' . rawurlencode($state), $part[1], 1, $found);
          $part[2] = rawurlencode($part[0]) . '=' . rawurlencode($return_url);
        }
        $rebuilt[] = $part[2];
      }
      if (!$found) {
        return;
      }
    }
    else {
      $rebuilt = array();
      $found = FALSE;
      foreach ($parts as $part) {
        if (!$found && strpos($part[0], 'openid') !== 0 && preg_match('/[?&]hauth[._]done=/', $part[1])) {
          $return_url = $part[1];
          $part[2] = rawurlencode($part[0]) . '=' . rawurlencode($return_url . '&state=' . $state);
          $found = TRUE;
        }
        $rebuilt[] = $part[2];
      }
      if (!$found) {
        return;
      }
      // Draugiem signs the return URL with the application key.
      if (strcasecmp($provider_id, 'Draugiem') === 0) {
        $config = hybridauth_get_provider_config($provider_id);
        $app_key = $config['keys']['secret'];
        if (!isset($names['hash']) || $names['hash'] !== md5($app_key . $return_url)) {
          watchdog('hybridauth', 'Could not bind the @provider login to the session, the login URL is not signed with the configured key.', array('@provider' => $provider_id), WATCHDOG_ERROR);
          return;
        }
        foreach ($rebuilt as $i => $part) {
          if (strpos($part, 'hash=') === 0) {
            $rebuilt[$i] = 'hash=' . md5($app_key . $return_url . '&state=' . $state);
          }
        }
      }
    }
    if (headers_sent()) {
      break;
    }
    header('Location: ' . $path . '?' . implode('&', $rebuilt) . (isset($fragment) ? '#' . $fragment : ''), TRUE);
    return;
  }
  if (isset($state) && headers_sent($file, $line)) {
    watchdog('hybridauth', 'Could not bind the @provider login to the session, output started at %file:%line.', array('@provider' => $provider_id, '%file' => $file, '%line' => $line), WATCHDOG_ERROR);
  }
}

/**
 * Initialize the user session before using the HybridAuth library.
 */
function hybridauth_session_start() {
  // Make sure that a user session exists.
  backdrop_session_start();
  // Special handling for HTTPS with normal session IDs and secure session IDs.
  // Duplicated sessions are created, so we need to pull out the correct session
  // data.
  global $is_https;
  if ($is_https && settings_get('https', FALSE)) {
    // If there is an existing session with the same secure session ID we need
    // to replace the $_SESSION contents with that.
    $session = db_query('SELECT session FROM {sessions} WHERE sid = :sid AND ssid = :sid', array('sid' => session_id()))->fetchField();
    if ($session) {
      // Overwrite $_SESSION with the data.
      session_decode($session);
      // Remove the duplicate session from the database.
      db_delete('sessions')->condition('sid', session_id())->execute();
    }
  }
}

/**
 * Returns HybridAuth widget with list of providers icons.
 */
function hybridauth_providers($js, $icon_pack) {
  $build = array(
    '#type' => 'hybridauth_widget',
    '#title' => '',
    '#hybridauth_widget_type' => 'list',
    '#hybridauth_widget_icon_pack' => $icon_pack,
  );

  $build['#title'] = t('Log in using your account with');
  return $build;
}

/**
 * Starts the HybridAuth login window for the specified provider.
 *
 * @param string $provider_id
 *   The ID of the provider to start the login window for.
 * @return mixed
 *   The result of the HybridAuth login window start process, or NULL if not
 *   applicable.
 */
function hybridauth_window_start($provider_id) {
  global $user;
  $openid_identifier = NULL;
  if ($provider_id == 'OpenID') {
    // The OpenID identity is only taken from the submitted form, so that
    // another site cannot start a login with an identity of its choosing.
    $form_state = array(
      'no_redirect' => TRUE,
      'build_info' => array('args' => array()),
    );
    $form = backdrop_build_form('hybridauth_openid_form', $form_state);
    if (!empty($form_state['executed'])) {
      $openid_identifier = $form_state['values']['openid_identifier'];
      // Anonymous forms have no token, so remember who submitted the form and
      // only finish the login for that user.
      hybridauth_session_start();
      $_SESSION['hybridauth_openid_uid'] = $user->uid;
      $_SESSION['hybridauth_openid_identifier'] = $openid_identifier;
    }
    elseif (!_hybridauth_window_openid_connected()) {
      return _hybridauth_window_render_form($form, $provider_id);
    }
  }

  // Make sure the session is started, HybridAuth library needs it.
  hybridauth_session_start();

  // Try to get HybridAuth instance.
  if ($hybridauth = hybridauth_get_instance()) {
    return _hybridauth_window_auth($hybridauth, $provider_id, TRUE);
  }
  else {
    backdrop_set_message(t('There was an error processing your request.'), 'error');
    _hybridauth_window_close(FALSE);
  }
}

/**
 * Checks whether the provider has returned from an OpenID login.
 *
 * A login is only finished for the user who submitted the OpenID form. A
 * connection started by anyone else, such as by another site posting the form
 * before the user logged in, is logged out.
 *
 * @return bool
 *   TRUE if the library has an OpenID login started by the current user.
 */
function _hybridauth_window_openid_connected() {
  global $user;
  // Without a session there is no login to finish.
  if (!backdrop_session_started()) {
    return FALSE;
  }
  hybridauth_session_start();
  if (empty($_SESSION['hybridauth_openid_identifier'])) {
    return FALSE;
  }
  $hybridauth = hybridauth_get_instance();
  if (!is_object($hybridauth) || !$hybridauth->isConnectedWith('OpenID')) {
    return FALSE;
  }
  if (isset($_SESSION['hybridauth_openid_uid']) && (int) $_SESSION['hybridauth_openid_uid'] === (int) $user->uid) {
    return TRUE;
  }
  unset($_SESSION['hybridauth_openid_uid']);
  $hybridauth->getAdapter('OpenID')->disconnect();
  return FALSE;
}

/**
 * Close the popup (if used) and redirect if there was no error.
 */
function _hybridauth_window_close($redirect = TRUE) {
  global $user;
  // Prevent devel module from spewing.
  $GLOBALS['devel_shutdown'] = FALSE;

  $destination = config_get('hybridauth.settings', 'hybridauth_destination');
  $destination_error = !empty($_GET['destination_error']) ? $_GET['destination_error'] : config_get('hybridauth.settings', 'hybridauth_destination_error');

  // Check if token replacements are allowed for the destination string.
  $destination = token_replace($destination, array('user' => $user), array('clear' => TRUE));
  $destination_error = token_replace($destination_error, array('user' => $user), array('clear' => TRUE));

  $destination = url($destination);
  $destination_error = url($destination_error);

  backdrop_add_js(array(
    'hybridauth' => array(
      'redirect' => $redirect ? 1 : 0,
      'destination' => $destination,
      'destination_error' => $destination_error,
    ),
  ), 'setting');
  backdrop_add_js(backdrop_get_path('module', 'hybridauth') . '/js/hybridauth.close.js');

  // Make sure that we send the correct content type with charset, otherwise
  // Firefox might repeat the GET request.
  // @see https://www.drupal.org/node/2648912
  backdrop_add_http_header('Content-Type', 'text/html; charset=utf-8');

  $page = element_info('page');
  // Don't show messages on this closing page, show them later.
  $page['#show_messages'] = FALSE;
  $page['page'] = t('Closing...');
  print theme('page', $page);
  backdrop_exit();
}

/**
 * Authenticate with the given provider in a popup window.
 *
 * @param object $hybridauth
 *   The HybridAuth instance.
 * @param string $provider_id
 *   The provider ID to authenticate with.
 * @param bool $start
 *   Whether this is the start of a login rather than a callback.
 *
 * @return void
 */
function _hybridauth_window_auth($hybridauth, $provider_id, $start = FALSE) {
  global $user;
  $error_code = NULL;
  if (is_object($hybridauth)) {
    try {
      if ($start) {
        $adapter = $hybridauth->getAdapter($provider_id);
        $_SESSION['hybridauth_pending'][$provider_id] = array(
          'uid' => $user->uid,
          'storage_id' => (new ReflectionClass($adapter))->getShortName(),
        );
        if ($adapter instanceof Hybridauth\Adapter\OpenID) {
          $token = backdrop_random_key();
          $_SESSION['hybridauth_pending'][$provider_id]['openid_token'] = $token;
          $config = hybridauth_get_config();
          $config['providers'][$provider_id]['callback'] = url('hybridauth/endpoint', array(
            'absolute' => TRUE,
            'language' => _hybridauth_language_default(),
            'query' => array('ha_openid' => $token),
          ));
          $hybridauth = new Hybridauth\Hybridauth($config);
        }
      }
      $adapter = $hybridauth->authenticate($provider_id);
      if ($start) {
        _hybridauth_pending_clear($provider_id);
      }
      $profile = (array) ($adapter->getUserProfile());
    }
    catch (Exception $e) {
      if ($start) {
        _hybridauth_pending_clear($provider_id);
      }
      watchdog_exception('hybridauth', $e);
      $error_code = $e instanceof Hybridauth\Exception\AuthorizationDeniedException ? 5 : $e->getCode();
    }
  }
  else {
    $error_code = $hybridauth;
  }

  if (!is_null($error_code)) {
    // Destroy the session started in hybridauth_window_start() if user is not
    // logged in.
    if (!user_is_logged_in()) {
      // Delete session only if it contains just HybridAuth data.
      $delete_session = TRUE;
      foreach ($_SESSION as $key => $value) {
        if ($key !== 'HYBRIDAUTH::STORAGE' &&
            $key !== 'hybridauth_state' &&
            $key !== 'hybridauth_openid_uid' &&
            $key !== 'hybridauth_openid_identifier') {
          $delete_session = FALSE;
        }
      }
      if ($delete_session) {
        session_destroy();
      }
    }
    switch ($error_code) {
      case 5:
        // Authentication failed. The user has canceled the authentication or
        // the provider refused the connection.
        break;

      case 0:
        // Unspecified error.
      case 1:
        // Hybridauth configuration error.
      case 2:
        // Provider not properly configured.
      case 3:
        // Unknown or disabled provider.
      case 4:
        // Missing provider application credentials (your application id, key
        // or secret).
      case 6:
        // User profile request failed.
      case 7:
        // User not connected to the provider.
      case 8:
        // Provider does not support this feature.
      default:
        // Report the error - this message is not shown to anonymous users as
        // we destroy the session - see below.
        backdrop_set_message(t('There was an error processing your request.'), 'error');
    }

    _hybridauth_window_close(FALSE);
  }

  $profile['provider'] = $provider_id;
  // Invoke hook_hybridauth_profile_alter().
  backdrop_alter('hybridauth_profile', $profile);
  // Process Backdrop authentication.
  return _hybridauth_window_process_auth($profile);
}

/**
 * Handle the Backdrop authentication.
 */
function _hybridauth_window_process_auth($data) {
  $config = config('hybridauth.settings');
  global $user;

  // User is already logged in, tries to add new identity.
  if (user_is_logged_in()) {
    // Identity is already registered.
    if ($identity = _hybridauth_identity_load($data)) {
      // Registered to this user.
      if ($user->uid == $identity['uid']) {
        backdrop_set_message(t('You have already registered this identity.'));
        _hybridauth_window_close();
      }
      // Registered to another user.
      else {
        backdrop_set_message(t('This identity is registered to another user.'), 'error');
        _hybridauth_window_close();
      }
    }
    // Identity is not registered - add it to the logged in user.
    else {
      _hybridauth_identity_save($data);
      backdrop_set_message(t('New identity added.'));
      _hybridauth_invoke_hooks('hybridauth_identity_added', $user, $data);
      _hybridauth_window_close();
    }
  }

  if ($identity = _hybridauth_identity_load($data)) {
    // Check if user is blocked.
    if ($account = _hybridauth_user_is_blocked_by_uid($identity['uid'])) {
      $account = user_load($identity['uid']);
      module_invoke_all('hybridauth_user_blocked', $account, $data);
      backdrop_set_message(t('The username %name has not been activated or is blocked.', array('%name' => $account->name)), 'error');
    }
    // Check for email verification timestamp.
    elseif (!_hybridauth_user_login_access_by_uid($identity['uid'])) {
      $data = unserialize($identity['data']);
      backdrop_set_message(t('You need to verify your e-mail address - !email.', array('!email' => $data['email'])), 'error');
      backdrop_set_message(t('A welcome message with further instructions has been sent to your e-mail address.'));
      _hybridauth_mail_notify('hybridauth_email_verification', user_load($identity['uid']));
    }
    else {
      $form_state['uid'] = $identity['uid'];
      user_login_submit(array(), $form_state);
      _hybridauth_invoke_hooks('hybridauth_user_login', $user, $data);
    }
  }
  // Handle duplicate email addresses.
  elseif ($config->get('hybridauth_duplicate_emails') && !empty($data['email']) && $account = user_load_by_mail($data['email'])) {
    // Add identity to existing account, only if emailVerified.
    if ($config->get('hybridauth_duplicate_emails') == 2 && $data['email'] == $data['emailVerified']) {
      _hybridauth_identity_save($data, $account->uid);
      backdrop_set_message(t('New identity added.'));
      _hybridauth_invoke_hooks('hybridauth_identity_added', $account, $data);
      $form_state['uid'] = $account->uid;
      user_login_submit(array(), $form_state);
      _hybridauth_invoke_hooks('hybridauth_user_login', $user, $data);
    }
    // Block registration - if (variable_get('hybridauth_duplicate_emails', 1) == 1) or
    // (variable_get('hybridauth_duplicate_emails', 1) == 2 && $data['email'] != $data['emailVerified'])
    else {
      backdrop_set_message(t('You are trying to login with email address of another user.'), 'error');
      if (!empty($account->data['hybridauth'])) {
        $providers = hybridauth_providers_list();
        backdrop_set_message(t('If you are completely sure it is your email address, try to login through %provider.',
          array('%provider' => $providers[$account->data['hybridauth']['provider']])), 'status');
      }
      else {
        backdrop_set_message(t('If you are completely sure it is your email address, try to login using your username and password on this site. If you don\'t remember your password - <a href="@password">request new password</a>.',
          array('@password' => url('user/password'))));
      }
    }
  }
  // Check if other modules want to block this registration.
  elseif ($message = _hybridauth_registration_block($data)) {
    // Destroy the session with the blocked authorized identity.
    session_destroy();
    if (is_string($message)) {
      backdrop_set_message($message, 'error');
    }
  }
  // Create new user account.
  else {
    $core_registration = config_get('system.core', 'user_register');
    $hybridauth_registration = $config->get('hybridauth_register');
    // Visitors can create accounts.
    $visitor_reg_allowed = [
      USER_REGISTER_VISITORS,
      USER_REGISTER_VISITORS_ADMINISTRATIVE_APPROVAL,
    ];
    if (($hybridauth_registration == 'core' && in_array($core_registration, $visitor_reg_allowed))
       || in_array($hybridauth_registration, $visitor_reg_allowed)) {
      _hybridauth_invoke_hooks('hybridauth_user_preinsert', $user, $data);
      $account = entity_create('user', array('is_new' => TRUE));

      // Check profile information for required fields.
      if ($additional_info = _hybridauth_check_additional_info($data)) {
        return $additional_info;
      }

      // As we have already checked for the additional info we can unset the plaintext $data['pass'] here.
      if (isset($data['pass'])) {
        $user_password = $data['pass'];
        unset($data['pass']);
      }

      // TODO: remove this global if possible.
      global $_hybridauth_data;
      $_hybridauth_data = $data;
      // Register this new user.
      $name = _hybridauth_make_username($data);
      $userinfo = array(
        'name' => $name,
        'pass' => empty($user_password) ? user_password() : $user_password,
        'init' => $data['email'],
        'status' => 1,
        'access' => REQUEST_TIME,
        'mail' => $data['email'],
        'data' => array('hybridauth' => $data),
      );
      // Invoke hook_hybridauth_userinfo_alter().
      backdrop_alter('hybridauth_userinfo', $userinfo, $data);

      $admin_approval_required = FALSE;
      // Admin approval is required.
      if (($config->get('hybridauth_register') == 'core' && config_get('system.core', 'user_register') == USER_REGISTER_VISITORS_ADMINISTRATIVE_APPROVAL)
         || $config->get('hybridauth_register') == USER_REGISTER_VISITORS_ADMINISTRATIVE_APPROVAL) {
        $userinfo['status'] = 0;
        $admin_approval_required = TRUE;
      }
      foreach ($userinfo as $key => $value) {
        $account->{$key} = $value;
      }
      $account_status = user_save($account);
      // Terminate if an error occurred during user_save().
      if (!$account_status) {
        backdrop_set_message(t('Error saving user account.'), 'error');
        _hybridauth_window_close();
      }
      _hybridauth_invoke_hooks('hybridauth_user_insert', $account, $data);
      _hybridauth_identity_save($data, $account->uid);
      _hybridauth_invoke_hooks('hybridauth_identity_added', $account, $data);

      $user_save_trigger = FALSE;
      $user_email_verify_trigger = FALSE;
      $user_login_trigger = TRUE;
      // Save user picture.
      if (config_get('system.core', 'user_pictures') && $config->get('hybridauth_pictures')) {
        $photo_url = $data['photoURL'];
        // Validate URL scheme to prevent SSRF via non-http(s) protocols (e.g.
        // file://, ftp://, gopher://, data:).
        if (!_hybridauth_picture_url_is_allowed($photo_url)) {
          watchdog('hybridauth', 'Invalid or unsafe picture URL provided: @url', array('@url' => $photo_url), WATCHDOG_WARNING);
        }
        else {
          $photo = backdrop_http_request($photo_url, array(
            'timeout' => 10,
            'max_redirects' => 3,
          ));
          if (!empty($photo->error)) {
            watchdog('hybridauth', 'Error while executing backdrop_http_request() to %url: %error.', array('%url' => $photo_url, '%error' => $photo->error), WATCHDOG_ERROR);
          }
          elseif ($photo->code != 200) {
            watchdog('hybridauth', 'Failed to fetch user picture from %url: received HTTP @code.', array('%url' => $photo_url, '@code' => $photo->code), WATCHDOG_WARNING);
          }
          elseif (strlen($photo->data) > 5 * 1024 * 1024) {
            // Enforce a size limit to mitigate memory exhaustion from large responses.
            watchdog('hybridauth', 'User picture too large from %url.', array('%url' => $photo_url), WATCHDOG_WARNING);
          }
          else {
            // Ensure the response Content-Type is an image to prevent
            // information disclosure from non-image responses being saved to disk.
            $content_type = !empty($photo->headers['content-type']) ? $photo->headers['content-type'] : '';
            if (!_hybridauth_picture_content_type_is_image($content_type)) {
              watchdog('hybridauth', 'Picture URL did not return an image content type: @type', array('@type' => $content_type), WATCHDOG_WARNING);
            }
            else {
              // Write to a temporary file and verify the content is a valid
              // image via Backdrop's image toolkit before saving as a managed file.
              $tmp_uri = 'temporary://hybridauth-picture-' . bin2hex(backdrop_random_bytes(8));
              if (file_unmanaged_save_data($photo->data, $tmp_uri, FILE_EXISTS_REPLACE)) {
                $image_info = image_get_info($tmp_uri);
                file_unmanaged_delete($tmp_uri);
                if (empty($image_info)) {
                  watchdog('hybridauth', 'Picture URL content is not a valid image: %url', array('%url' => $photo_url), WATCHDOG_WARNING);
                }
                else {
                  $extension = !empty($image_info['extension']) ? $image_info['extension'] : 'jpg';
                  if ($file = file_save_data($photo->data, 'temporary://hybridauth-picture-' . $account->uid . '.' . $extension)) {
                    // To make user_save() to process the file and move it.
                    $file->status = 0;
                    $edit['picture'] = $file;
                    $user_save_trigger = TRUE;
                  }
                  else {
                    watchdog('hybridauth', 'Failed to save user image from url %url.', array('%url' => $photo_url), WATCHDOG_ERROR);
                  }
                }
              }
            }
          }
        }
      }
      // Admin approval is required.
      if ($admin_approval_required) {
        $user_login_trigger = FALSE;
        _user_mail_notify('register_pending_approval', $account);
        backdrop_set_message(t('Thank you for applying for an account. Your account is currently pending approval by the site administrator.<br />In the meantime, a welcome message with further instructions has been sent to your e-mail address.'));
      }
      // Email verification is required.
      elseif (!empty($data['email']) && $data['email'] != $data['emailVerified']
         && ((!$config->get('hybridauth_email_verification') && config_get('system.core', 'user_email_verification')) || $config->get('hybridauth_email_verification') == 1)) {
        $user_login_trigger = FALSE;
        // Backdrop birthday timestamp, Jan 15, 2015 = 1421301600 :).
        $edit['login'] = 1421301600;
        $user_save_trigger = TRUE;
        $user_email_verify_trigger = TRUE;
      }

      if ($user_save_trigger) {
        // Hack to remove one notice from Legal module.
        if (module_exists('legal')) {
          $edit['legal_accept'] = NULL;
        }
        foreach ($edit as $key => $value) {
          $account->{$key} = $value;
        }
        $account_status = user_save($account);
      }
      if ($user_email_verify_trigger) {
        _hybridauth_mail_notify('hybridauth_email_verification', $account);
        backdrop_set_message(t('A welcome message with further instructions has been sent to your e-mail address.'));
      }

      // Log user in.
      if ($user_login_trigger) {
        $form_state['uid'] = $account->uid;
        user_login_submit(array(), $form_state);
        _hybridauth_invoke_hooks('hybridauth_user_login', $user, $data);
      }
    }
    else {
      if ($hybridauth_registration == USER_REGISTER_ADMINISTRATORS_ONLY && $core_registration != USER_REGISTER_ADMINISTRATORS_ONLY) {
        // Visitors can't register accounts through HybridAuth.
        $message = t('Sorry, you are not allowed to create an account this way. Please, <a href="@register">create a new account here first</a>.', array('@register' => url('user/register')));
      }
      else {
        // Only admin can create accounts.
        $message = t('Sorry, new account registration is not allowed. If you have an account with a different email address or provider, please try to login using that account.');
      }
      backdrop_set_message($message, 'error');
      _hybridauth_window_close(FALSE);
    }
  }

  _hybridauth_window_close();
}

/**
 * Checks if additional information is required for the user registration based
 * on the provided data.
 */
function _hybridauth_check_additional_info($data) {
  $config = config('hybridauth.settings');
  $show_form = FALSE;

  if (empty($data['username']) && $config->get('hybridauth_registration_username_change')) {
    $show_form = TRUE;
  }
  if (empty($data['pass']) && $config->get('hybridauth_registration_password')) {
    $show_form = TRUE;
  }
  $required_fields = array_filter($config->get('hybridauth_required_fields'));
  foreach ($required_fields as $key => $value) {
    if (empty($data[$key]) && !($data[$key] === 0)) {
      $show_form = TRUE;
      break;
    }
  }
  // Allow other modules to show pre-registration form.
  // Invoke hook_hybridauth_registration_form().
  foreach (module_invoke_all('hybridauth_registration_form', $data) as $value) {
    if ($value) {
      $show_form = TRUE;
    }
  }

  if ($show_form) {
    $form = backdrop_get_form('hybridauth_additional_info_form', $data);
    return _hybridauth_window_render_form($form, $data['provider']);
  }
}

/**
 * Renders the additional information form for the user registration in the
 * appropriate window type (current or popup).
 */
function _hybridauth_window_render_form($form, $provider_id) {
  $window_type = config_get('hybridauth.settings', 'hybridauth_provider_' . $provider_id . '_window_type');

  if ($window_type == 'current') {
    return $form;
  }
  else { // 'popup' or modal ('colorbox', 'shadowbox', 'fancybox', 'lightbox2')
    $page = element_info('page');
    $page['page'] = theme('status_messages') . backdrop_render($form);
    print theme('page', $page);
  }

  backdrop_exit();
}

/**
 * Builds the additional information form for the user registration.
 */
function hybridauth_additional_info_form($form, &$form_state, $data) {
  $config = config('hybridauth.settings');
  $form['data'] = array(
    '#type' => 'value',
    '#value' => $data,
  );
  // The form is first shown on the endpoint callback URL, which only accepts
  // provider responses. Submit it to the provider window path instead, where
  // the already connected provider continues the registration.
  $form['#action'] = url('hybridauth/window/' . $data['provider']);
  $form['fset'] = array(
    '#type' => 'fieldset',
    '#title' => t('Required information'),
    '#description' => t('Please fill in additional information to complete your registration.'),
  );

  if ($config->get('hybridauth_registration_username_change')) {
    $form['fset']['username'] = array(
      '#type' => 'textfield',
      '#title' => t('Username'),
      '#maxlength' => USERNAME_MAX_LENGTH,
      '#required' => TRUE,
      '#attributes' => array('class' => array('username')),
      '#default_value' => _hybridauth_make_username($data, TRUE),
      '#description' => t('Choose your username.') . ' '
      . t('Spaces are allowed; punctuation is not allowed except for periods, hyphens, apostrophes, and underscores.'),
    );
    if (module_exists('username_check')) {
      _username_check_load_resources('auto');
      $form['fset']['username']['#field_suffix'] = '<span id="username-check-informer">&nbsp;</span>';
      $form['fset']['username']['#suffix'] = '<div id="username-check-message"></div>';
    }
    elseif (module_exists('friendly_register')) {
      friendly_register_load_resources();
      $form['fset']['username']['#attributes']['class'][] = 'friendly-register-name';
    }
  }
  if ($config->get('hybridauth_registration_password')) {
    $form['fset']['pass'] = array(
      '#type' => 'password_confirm',
      // '#title' => t('Password'),
      '#required' => TRUE,
    );
  }

  $hybridauth_fields = hybridauth_fields_list();
  $required_fields = array_filter($config->get('hybridauth_required_fields'));
  foreach ($required_fields as $key => $value) {
    if (empty($data[$key]) && !($data[$key] === 0)) {
      $form['fset'][$key] = array(
        '#type' => 'textfield',
        '#title' => $hybridauth_fields[$key],
        '#required' => TRUE,
      );
      if ($key == 'email') {
        $form['fset'][$key]['#maxlength'] = EMAIL_MAX_LENGTH;
        $form['fset'][$key]['#description'] = t('A valid e-mail address. All e-mails from the system will be sent to this address. The e-mail address is not made public and will only be used if you wish to receive a new password or wish to receive certain news or notifications by e-mail.');
      }
      if ($key == 'gender') {
        $form['fset'][$key]['#type'] = 'radios';
        $form['fset'][$key]['#options'] = array(
          'male' => t('Male'),
          'female' => t('Female'),
        );
      }
    }
  }

  $form['fset']['actions'] = array('#type' => 'actions');
  $form['fset']['actions']['submit'] = array(
    '#type' => 'submit',
    '#value' => t('Submit'),
  );

  return $form;
}

/**
 * Validates the additional information form for the user registration.
 */
function hybridauth_additional_info_form_validate($form, &$form_state) {
  // Validate username.
  if (isset($form_state['values']['username'])) {
    if ($error = user_validate_name($form_state['values']['username'])) {
      form_set_error('username', $error);
    }
    elseif (user_load_by_name($form_state['values']['username'])) {
      form_set_error('username', t('The name %name is already taken.', array('%name' => $form_state['values']['username'])));
    }
  }

  if (isset($form_state['values']['email'])) {
    // Trim whitespace from mail, to prevent confusing 'e-mail not valid'
    // warnings often caused by cutting and pasting.
    $mail = trim($form_state['values']['email']);
    form_set_value($form['fset']['email'], $mail, $form_state);

    // Validate the e-mail address.
    if ($error = user_validate_mail($form_state['values']['email'])) {
      form_set_error('email', $error);
    }
  }
}

/**
 * Submits the additional information form for the user registration.
 * Processes and stores the provided data.
 */
function hybridauth_additional_info_form_submit($form, &$form_state) {
  $data = $form_state['values']['data'];
  $required_fields = array_filter(config_get('hybridauth.settings', 'hybridauth_required_fields'));

  foreach ($required_fields as $key => $value) {
    if (empty($data[$key]) && !($data[$key] === 0)) {
      $data[$key] = $form_state['values'][$key];
      if (!isset($data['manual']) || is_array($data['manual'])) {
        $data['manual'][] = $key;
      }
    }
  }

  if (isset($form_state['values']['username'])) {
    $data['username'] = $form_state['values']['username'];
    if (!isset($data['manual']) || is_array($data['manual'])) {
      $data['manual'][] = 'username';
    }
  }
  if (isset($form_state['values']['pass'])) {
    $data['pass'] = $form_state['values']['pass'];
    if (!isset($data['manual']) || is_array($data['manual'])) {
      $data['manual'][] = 'pass';
    }
  }

  if (isset($data['manual']) && is_array($data['manual'])) {
    $data['manual'] = implode(',', $data['manual']);
  }

  _hybridauth_window_process_auth($data);
}

/**
 * Form builder for the OpenID login form.
 */
function hybridauth_openid_form($form, &$form_state) {
  $form['openid_identifier'] = array(
    '#type' => 'textfield',
    '#title' => t('OpenID Identity'),
    '#description' => t('Type your OpenID identity you want to use.'),
  );

  $form['actions'] = array('#type' => 'actions');
  $form['actions']['submit'] = array(
    '#type' => 'submit',
    '#value' => t('Submit'),
  );

  return $form;
}

/**
 * Menu callback; manage HybridAuth identities for the specified user.
 */
function hybridauth_user_identity($account) {
  global $user;
  backdrop_set_title(user_format_name($account));

  $identities = _hybridauth_identity_load_by_uid($account->uid);
  $providers = hybridauth_providers_list();

  $header = array(t('Authentication provider'), t('Identity'), t('Delete'));
  $rows = array();
  $data_array = array();
  foreach ($identities as $identity) {
    $name = '';
    $data = unserialize($identity['data']);
    $data_array[] = $data;
    if (!empty($data['displayName'])) {
      $name = $data['displayName'];
    }
    if (!empty($data['profileURL'])) {
      if ($name != '') {
        l($name, $data['profileURL'], array('attributes' => array('target' => '_blank'), 'external' => TRUE));
      }
      else {
        $name = l($data['profileURL'], $data['profileURL'], array('attributes' => array('target' => '_blank'), 'external' => TRUE));
      }
    }
    $rows[] = array(
      $providers[$data['provider']]['name'],
      $name,
      l(t('Delete'), 'user/' . $account->uid . '/hybridauth/delete/' . $identity['id']),
    );
  }

  $build = array();
  $build['identity'] = array(
    '#theme' => 'table',
    '#header' => $header,
    '#rows' => $rows,
    '#sticky' => FALSE,
    '#empty' => t("You don't have any identities yet."),
  );

  // Add more identities.
  if ($account->uid == $user->uid && user_access('use hybridauth')) {
    $build['hybridauth_widget'] = array(
      '#type' => 'hybridauth_widget',
      '#title' => t('Add more identities'),
      '#weight' => 10,
      '#hybridauth_widget_type' => 'list',
      '#hybridauth_destination' => '',
      '#hybridauth_destination_error' => '',
    );
  }

  if (config_get('hybridauth.settings', 'hybridauth_debug')) {
    $connected_providers = hybridauth_get_connected_providers();
    $build['connected_providers'] = array(
      '#markup' => t('Currently connected to (session data):') . ' ' . implode(', ', $connected_providers),
      '#weight' => 15,
    );
  }

  // Tokens browser for admins.
  if (user_access('administer site configuration') || user_access('administer users')) {
    $build['vtabs'] = array(
      '#type' => 'vertical_tabs',
      '#weight' => 20,
    );

    $header = array(t('Token'), t('Value'));
    // User tokens.
    if (!empty($account->data['hybridauth'])) {
      $build['vtabs']['fset_user_tokens'] = array(
        '#type' => 'fieldset',
        '#title' => t('User tokens'),
      );

      $rows = array();
      foreach ($account->data['hybridauth'] as $key => $value) {
        $rows[] = array(check_plain('[user:hybridauth:' . $key . ']'), _hybridauth_token_browser_value($value));
      }
      $build['vtabs']['fset_user_tokens']['tokens'] = array(
        '#theme' => 'table',
        '#header' => $header,
        '#rows' => $rows,
        '#sticky' => FALSE,
      );
    }

    // Data from auth providers.
    foreach ($data_array as $data) {
      $build['vtabs']['fset_' . $data['provider'] . '_' . $data['identifier']] = array(
        '#type' => 'fieldset',
        '#title' => $providers[$data['provider']]['name'],
      );

      $rows = array();
      foreach ($data as $key => $value) {
        $rows[] = array(check_plain($key), _hybridauth_token_browser_value($value));
      }
      $build['vtabs']['fset_' . $data['provider'] . '_' . $data['identifier']]['tokens'] = array(
        '#theme' => 'table',
        '#header' => $header,
        '#rows' => $rows,
        '#sticky' => FALSE,
      );
    }
  }

  return $build;
}

/**
 * Formats a profile value for a table cell in the admin token browser.
 *
 * Profile data comes from the authentication provider or the additional info
 * form, so it is escaped. Arrays and objects are printed with print_r() and
 * escaped, since theme_table() would read an array cell as cell data and
 * attributes, and an object cannot be printed as a string.
 *
 * @param mixed $value
 *   A value from the stored HybridAuth profile data.
 *
 * @return string
 *   The escaped value.
 */
function _hybridauth_token_browser_value($value) {
  if (is_array($value) || is_object($value)) {
    $value = print_r($value, TRUE);
  }
  return check_plain((string) $value);
}

/**
 * Form callback for deleting a HybridAuth user identity.
 *
 * @param array $form
 *   The form array.
 * @param array $form_state
 *   The form state array.
 * @param object $account
 *   The user account object.
 * @param int $id
 *   The ID of the HybridAuth identity to delete.
 */
function hybridauth_user_identity_delete($form, &$form_state, $account, $id) {
  $del_identity = _hybridauth_identity_load_by_id($id);
  if (!$del_identity || $account->uid != $del_identity['uid']) {
    backdrop_set_message(t('You are trying to delete non-existing identity.'), 'error');
    backdrop_access_denied();
    // See https://drupal.org/node/2020351 and
    // https://api.drupal.org/api/backdrop/includes%21common.inc/function/backdrop_access_denied/7
    backdrop_exit();
  }
  $del_identity_data = unserialize($del_identity['data']);
  $username = user_format_name($account);
  $question = t('Are you sure you want to detach the HybridAuth identity !identity from %user?',
    array(
      '!identity' => l($del_identity_data['profileURL'], $del_identity_data['profileURL'], array('attributes' => array('target' => '_blank'), 'external' => TRUE)),
      '%user' => $username,
    ));

  $form = array();
  $form['#user'] = $account;
  $form['#del_identity'] = $del_identity;
  $form['#del_identity_data'] = $del_identity_data;
  $form['question'] = array(
    '#markup' => $question,
    '#prefix' => '<div>',
    '#suffix' => '</div>',
  );

  if (!empty($account->data['hybridauth']) && $account->data['hybridauth']['provider'] == $del_identity_data['provider'] &&
    $account->data['hybridauth']['identifier'] == $del_identity_data['identifier']) {
    $identities = _hybridauth_identity_load_by_uid($account->uid);
    $providers = hybridauth_providers_list();
    $options = array();
    foreach ($identities as $key => $identity) {
      $data = unserialize($identity['data']);
      if ($key != $id) {
        $options[$key] = $providers[$identity['provider']] . ' - ' . l($data['profileURL'], $data['profileURL'], array('attributes' => array('target' => '_blank'), 'external' => TRUE));
      }
    }

    if (!empty($options)) {
      $form['explanation'] = array(
        '#markup' => t('This identity was used to create your account. Please choose another identity to replace it.'),
        '#prefix' => '<div>',
        '#suffix' => '</div>',
      );
      $form['identity_choice'] = array(
        '#type' => 'radios',
        // '#title' => t('Identities'),
        '#options' => $options,
        '#default_value' => count($options) == 1 ? $key : NULL,
        // '#required' => TRUE, //required has bugs with radios http://drupal.org/node/811542.
      );
    }
    else {
      $form['explanation'] = array(
        '#markup' => t('This identity was used to create your account. To delete it you should first add another identity to your account.'),
        '#prefix' => '<div>',
        '#suffix' => '</div>',
      );
      // Add more identities.
      if (user_access('use hybridauth')) {
        $form['hybridauth_widget'] = array(
          '#type' => 'hybridauth_widget',
          '#title' => t('Add more identities'),
          '#weight' => 10,
          '#hybridauth_widget_type' => 'list',
          '#hybridauth_destination' => '',
          '#hybridauth_destination_error' => '',
        );
      }
      return $form;
    }
  }

  $form = confirm_form($form, '', 'user/' . $account->uid . '/hybridauth');
  backdrop_set_title($username);

  return $form;
}

/**
 * Validates the identity deletion form for the user.
 */
function hybridauth_user_identity_delete_validate($form, &$form_state) {
  if (!empty($form['identity_choice']) && empty($form_state['values']['identity_choice'])) {
    form_set_error('identity_choice', t('Please choose identity for replacement.'));
  }
}

/**
 * Submits the identity deletion form for the user.
 * Processes the replacement identity and deletes the selected identity.
 */
function hybridauth_user_identity_delete_submit($form, &$form_state) {
  $account = entity_create('user', $form['#user']);
  $del_identity = $form['#del_identity'];
  $del_identity_data = $form['#del_identity_data'];
  if (!empty($form_state['values']['identity_choice'])) {
    // Change hybridauth data used for tokens.
    $identity = _hybridauth_identity_load_by_id($form_state['values']['identity_choice']);
    $data = unserialize($identity['data']);
    $account->data['hybridauth'] = $data;
    // Change name.
    // $name = _hybridauth_make_username($data);
    // $account->name = $name;.
    user_save($account);
  }

  $deleted = _hybridauth_identity_delete_by_id($del_identity['id']);
  if ($deleted) {
    backdrop_set_message(t('Identity deleted.'));
    _hybridauth_invoke_hooks('hybridauth_identity_deleted', $account, $del_identity_data);
  }

  if ($hybridauth = hybridauth_get_instance()) {
    if (is_object($hybridauth)) {
      $adapter = $hybridauth->getAdapter($del_identity['provider']);
      $adapter->disconnect();
    }
  }

  $form_state['redirect'] = 'user/' . $account->uid . '/hybridauth';
}

/**
 * Returns TRUE when the URL scheme is http or https.
 *
 * Extracted for unit-testability of the SSRF scheme check.
 */
function _hybridauth_picture_url_is_allowed($url) {
  $parsed = parse_url($url);
  if ($parsed === FALSE || empty($parsed['scheme'])) {
    return FALSE;
  }
  return in_array(strtolower($parsed['scheme']), array('http', 'https'));
}

/**
 * Returns TRUE when the Content-Type header indicates an image.
 *
 * Extracted for unit-testability of the content-type guard.
 */
function _hybridauth_picture_content_type_is_image($content_type) {
  return (bool) preg_match('/^image\//i', $content_type);
}
