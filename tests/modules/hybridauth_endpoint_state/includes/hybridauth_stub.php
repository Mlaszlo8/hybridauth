<?php
/**
 * Stand in for the HybridAuth library's v3 facade and provider adapter. The
 * stub implements the HybridAuth v3 namespaced API.
 */

namespace Hybridauth;

/**
 *
 */
class Hybridauth {

  /**
   *
   */
  public function __construct($config = array()) {}

  /**
   *
   */
  public function isConnectedWith($provider_id) {
    $storage = $_SESSION["HYBRIDAUTH::STORAGE"] ?? array();
    $provider_id = strtolower($provider_id);
    return !empty($storage[$provider_id . ".access_token"]) || !empty($storage[$provider_id . ".user"]);
  }

  /**
   *
   */
  public function getAdapter($provider_id) {
    return new \Hybridauth\Adapter\Adapter($provider_id);
  }

  /**
   *
   */
  public function authenticate($provider_id) {
    if (!empty($_GET["hauth_start"])) {
      $_SESSION["HYBRIDAUTH::STORAGE"]["hybridauth.started"] = 1;
      session_write_close();
      $location = state_get("hybridauth_test_authorize_url" ?? "");
      header("Location: " . $location);
      die();
    }
    if (!empty($_GET["hauth_done"])) {
      $provider_id = strtolower($_GET["hauth_done"]);
      $_SESSION["HYBRIDAUTH::STORAGE"][$provider_id . ".access_token"] = 1;
      $_SESSION["HYBRIDAUTH::STORAGE"][$provider_id . ".user"] = 1;
      session_write_close();
      print "Provider response accepted by the library.";
      die();
    }
    $adapter = $this->getAdapter($provider_id);
    $adapter->authenticate();
    return $adapter;
  }

  /**
   *
   */
  public function getConnectedProviders() {
    return array();
  }
}

namespace Hybridauth\Adapter;

/**
 *
 */
class Adapter {
  protected $id;

  /**
   *
   */
  public function __construct($provider_id) {
    $this->id = $provider_id;
  }

  /**
   *
   */
  public function authenticate() {
    if ($this->id === "OpenID") {
      $storage = $_SESSION["HYBRIDAUTH::STORAGE"] ?? array();
      $identity = !empty($storage["openid.user"]) ? "none" : (!empty($_SESSION["hybridauth_openid_identifier"]) ? $_SESSION["hybridauth_openid_identifier"] : "none");
      print "OpenID identity: " . $identity;
      die();
    }
    throw new \Exception("Cancelled", 5);
  }

  /**
   *
   */
  public function getUserProfile() {
    return (object) array();
  }

  /**
   *
   */
  public function disconnect() {
    $provider_id = strtolower($this->id);
    unset($_SESSION["HYBRIDAUTH::STORAGE"][$provider_id . ".access_token"]);
    unset($_SESSION["HYBRIDAUTH::STORAGE"][$provider_id . ".user"]);
  }
}
