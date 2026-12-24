<?php
/**
 * @file
 * Test adapters using bundled protocol implementations without network calls.
 */

class HybridAuthV3TestGoogle extends Hybridauth\Provider\Google {
  public function __construct($config = array(), $http_client = NULL, $storage = NULL, $logger = NULL) {
    parent::__construct($config, new HybridAuthV3TestHttpClient(), $storage, $logger);
  }
}

class HybridAuthV3TestGitHub extends HybridAuthV3TestGoogle {}

class HybridAuthV3TestTwitter extends Hybridauth\Provider\Twitter {
  public function __construct($config = array(), $http_client = NULL, $storage = NULL, $logger = NULL) {
    parent::__construct($config, new HybridAuthV3TestHttpClient(), $storage, $logger);
  }

  public function getUserProfile() {
    $profile = new Hybridauth\User\Profile();
    $profile->identifier = 'test-twitter-id';
    $profile->email = 'v3-twitter@example.com';
    $profile->emailVerified = $profile->email;
    $profile->firstName = 'Test';
    $profile->lastName = 'Twitter';
    return $profile;
  }
}

class HybridAuthV3TestSteam extends Hybridauth\Adapter\OpenID {
  protected $openidIdentifier = 'https://openid.example/id';

  protected function initialize() {
    $host = parse_url($this->callback, PHP_URL_HOST);
    $port = parse_url($this->callback, PHP_URL_PORT);
    $this->openIdClient = new HybridAuthV3TestLightOpenID($host . ($port ? ':' . $port : ''), NULL);
  }
}

class HybridAuthV3TestOpenID extends HybridAuthV3TestSteam {
  protected $openidIdentifier = '';
}

class HybridAuthV3TestLightOpenID extends Hybridauth\Thirdparty\OpenID\LightOpenID {
  public function discover($url) {
    $this->server = 'https://openid.example/authorize';
    $this->version = state_get('hybridauth_v3_test_openid_version', 2);
    $this->identifier_select = $this->version === 2;
    return $this->server;
  }

  protected function request($url, $method = 'GET', $params = array(), $update_claimed_id = FALSE) {
    state_set('hybridauth_v3_test_openid_verifications', state_get('hybridauth_v3_test_openid_verifications', 0) + 1);
    return $params['openid.sig'] === 'test-signature' ? "is_valid:true\n" : "is_valid:false\n";
  }
}

class HybridAuthV3TestHttpClient implements Hybridauth\HttpClient\HttpClientInterface {
  protected $body = '';

  public function request($uri, $method = 'GET', $parameters = array(), $headers = array(), $multipart = FALSE) {
    if ($uri === 'https://oauth2.googleapis.com/token') {
      state_set('hybridauth_v3_test_exchanges', state_get('hybridauth_v3_test_exchanges', 0) + 1);
      $this->body = json_encode(array('access_token' => 'test-token', 'token_type' => 'Bearer'));
    }
    elseif ($uri === 'https://api.twitter.com/oauth/request_token') {
      $this->body = 'oauth_token=test-request-token&oauth_token_secret=test-request-secret&oauth_callback_confirmed=true';
    }
    elseif ($uri === 'https://api.twitter.com/oauth/access_token') {
      state_set('hybridauth_v3_test_exchanges', state_get('hybridauth_v3_test_exchanges', 0) + 1);
      $this->body = 'oauth_token=test-access-token&oauth_token_secret=test-access-secret';
    }
    elseif (strpos($uri, 'https://www.googleapis.com/oauth2/v3/userinfo') === 0) {
      $this->body = json_encode(array(
        'sub' => 'test-google-id',
        'name' => 'Test User',
        'given_name' => 'Test',
        'family_name' => 'User',
        'email' => 'v3-test@example.com',
        'email_verified' => TRUE,
      ));
    }
    else {
      throw new RuntimeException('Unexpected test HTTP request: ' . $uri);
    }
    return $this->body;
  }

  public function getResponseBody() {
    return $this->body;
  }

  public function getResponseHeader() {
    return array();
  }

  public function getResponseHttpCode() {
    return 200;
  }

  public function getResponseClientError() {
    return NULL;
  }
}
