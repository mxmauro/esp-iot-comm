#include "iot_comm/provisioning/wifi.h"
#include "iot_comm/utils/network.h"
#include <esp_check.h>
#include <esp_event.h>
#include <esp_log.h>
#include <esp_netif_ip_addr.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <esp_wifi.h>
#include <lwip/sockets.h>
#include <mdns.h>
#include <mutex.h>
#include <nvs_flash.h>
#include <rundown_protection.h>
#include <storage/nvs.h>
#include <string.h>
#include <task.h>

static const char* TAG            = "WIFI-PROV";
static const char* NVSNamespace   = "iotcomm-wifi";
static const char* NVSKeyHostname = "hostname";

#define STA_TRANSITION_DELAY_US 150000

ESP_EVENT_DEFINE_BASE(WifiMgrEventBase);

typedef enum wifi_mgr_internal_event_e {
    WifiMgrInternalEventStartSta = 1,
    WifiMgrInternalEventProvisioningRequired = 2,
    WifiMgrInternalEventProvisioningStarted = 3,
    WifiMgrInternalEventProvisioningStopped = 4,
    WifiMgrInternalEventRecoveryProvisioningTimeout = 5
} wifi_mgr_internal_event_t;

// -----------------------------------------------------------------------------

typedef struct dhcps_lease_s {
    bool       enable;
    ip4_addr_t start_ip;
    ip4_addr_t end_ip;
} dhcps_lease_t;

// -----------------------------------------------------------------------------

static RundownProtection_t rp = RUNDOWN_PROTECTION_INIT_STATIC;
static Mutex mtx;
static Mutex cpDnsMtx;

static esp_netif_t* defNetIfWifiSta = nullptr;
static esp_netif_t* defNetIfWifiAp = nullptr;

static bool provisioned = false;
static bool mdnsInitialized = false;
static bool staAutoConnectEnabled = false;
static bool recoveryProvisioningActive = false;
static uint32_t staConnectTimeoutMs = 0;
static uint32_t recoveryPortalTimeoutMs = 0;

typedef struct captive_portal_config_s {
    char ssid[sizeof(static_cast<wifi_config_t*>(nullptr)->ap.ssid)];
    char password[sizeof(static_cast<wifi_config_t*>(nullptr)->ap.password)];
    uint8_t                                 channel;
    WifiMgrProvisioningStartCallback_t      start;
    WifiMgrProvisioningStopCallback_t       stop;
    WifiMgrProvisioningHttpRequestHandler_t httpReq;
    void*                                   ctx;
} captive_portal_config_t;

static captive_portal_config_t cpConfig = {};

static httpd_handle_t cpHttpServer = nullptr;
static bool cpActive = false;
static WifiMgrProvisioningStopCallback_t cpDeinitHandler = nullptr;
static WifiMgrProvisioningHttpRequestHandler_t cpHttpReqHandler = nullptr;
static void* cpHandlerCtx = nullptr;

static Task_t cpDnsTask = nullptr;
static int cpDnsSocket = -1;
static uint8_t cpDnsIP[4] = {0};

static char cpDhcpUri[32] = {0};

static WifiMgrEventHandler_t handler = nullptr;
static void* handlerCtx = nullptr;
static bool connected = false;
static bool staTransitionPending = false;
static esp_timer_handle_t staTransitionTimer = nullptr;
static esp_timer_handle_t staConnectTimeoutTimer = nullptr;
static esp_timer_handle_t recoveryPortalTimeoutTimer = nullptr;
static float maxWifiPower = 0.0f;

// -----------------------------------------------------------------------------

static void wifiMgrDeinitNoLock();
static esp_err_t initNetworkAndProvisioning(WifiMgrConfig_t* config);
static void onEvent(void* arg, esp_event_base_t eventBase, int32_t eventId, void* eventData);
static void onManagerEvent(void* arg, esp_event_base_t eventBase, int32_t eventId, void* eventData);
static void staTransitionTimerCallback(void* arg);
static void staConnectTimeoutTimerCallback(void* arg);
static void recoveryPortalTimeoutTimerCallback(void* arg);
static void postManagerEvent(wifi_mgr_internal_event_t event);
static void performStaModeTransition();
static esp_err_t startProvisioning(const WifiMgrSoftApConfig_t* softAP, const WifiMgrProvisioningHandlerConfig_t* provisioning,
                                   bool recovery);
static esp_err_t startCaptivePortal();
static esp_err_t startStaConnectTimeout();
static void stopStaConnectTimeout();
static esp_err_t startRecoveryPortalTimeout();
static void stopRecoveryPortalTimeout();
static esp_err_t setWifiTxPower(float power);
static esp_err_t loadStoredHostnameOrDefault(char hostname[MAX_HOSTNAME_LEN + 1]);
static esp_err_t saveStoredHostname(const char* hostname);
static esp_err_t eraseStoredHostname();
static esp_err_t setCustomAddressInAP(esp_netif_t* netIf);
static esp_err_t setNetifHostname(esp_netif_t* netIf, const char* hostname);
static esp_err_t captivePortalSetupDhcpUrl();
static esp_err_t captivePortalSetupDns();
static esp_err_t captivePortalCatchAllHandler(httpd_req_t* req);
static void cpDnsServerTask(Task_t task, void* arg);
static void stopCaptivePortal();
static esp_err_t logProvisioningStartupStep(const char* step, esp_err_t err);

// -----------------------------------------------------------------------------

esp_err_t wifiMgrInit(WifiMgrConfig_t* config)
{
    AutoMutex lock(mtx);
    esp_err_t err;

    if (!(config && config->handler))
    {
        return ESP_ERR_INVALID_ARG;
    }
    wifiMgrDeinitNoLock();

    handler = config->handler;
    handlerCtx = config->handlerCtx;
    staConnectTimeoutMs = config->staConnectTimeoutMs;
    recoveryPortalTimeoutMs = config->recoveryPortalTimeoutMs;

    err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND)
    {
        err = nvs_flash_erase();
        if (err == ESP_OK)
        {
            err = nvs_flash_init();
        }
    }
    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to initialize NVS. Error: %d.", err);
        wifiMgrDeinitNoLock();
        return err;
    }

    err = initNetworkAndProvisioning(config);
    if (err != ESP_OK)
    {
        wifiMgrDeinitNoLock();
        return err;
    }

    ESP_LOGI(TAG, "Manager initialized successfully.");
    return ESP_OK;
}

esp_err_t wifiMgrStartProvisioning(const WifiMgrSoftApConfig_t* softAP, const WifiMgrProvisioningHandlerConfig_t* provisioning)
{
    AutoMutex lock(mtx);

    return startProvisioning(softAP, provisioning, false);
}

esp_err_t wifiMgrStartRecoveryProvisioning(const WifiMgrSoftApConfig_t* softAP, const WifiMgrProvisioningHandlerConfig_t* provisioning)
{
    AutoMutex lock(mtx);

    if (!handler || !provisioned)
    {
        return ESP_ERR_INVALID_STATE;
    }
    if (staConnectTimeoutMs == 0 || recoveryPortalTimeoutMs == 0)
    {
        return ESP_ERR_INVALID_STATE;
    }
    return startProvisioning(softAP, provisioning, true);
}

static esp_err_t startProvisioning(const WifiMgrSoftApConfig_t* softAP, const WifiMgrProvisioningHandlerConfig_t* provisioning,
                                   bool recovery)
{
    esp_err_t err;

    if (!(handler && softAP && softAP->ssid && softAP->ssid[0] != 0 && provisioning && provisioning->httpReq))
    {
        return ESP_ERR_INVALID_ARG;
    }
    if (strlen(softAP->ssid) >= sizeof(cpConfig.ssid) || (softAP->password && strlen(softAP->password) >= sizeof(cpConfig.password)))
    {
        return ESP_ERR_INVALID_ARG;
    }
    if (cpHttpServer || staTransitionPending)
    {
        ESP_LOGE(TAG, "Cannot start provisioning; HTTP server or STA transition is already active.");
        return ESP_ERR_INVALID_STATE;
    }

    ESP_LOGI(TAG, "Switching to provisioning SoftAP mode.");
    stopStaConnectTimeout();
    staAutoConnectEnabled = false;
    connected = false;
    esp_wifi_disconnect();
    err = esp_wifi_stop();
    if (err != ESP_OK && err != ESP_ERR_WIFI_NOT_STARTED)
    {
        return logProvisioningStartupStep("stop previous Wi-Fi mode", err);
    }

    memset(&cpConfig, 0, sizeof(cpConfig));
    strlcpy(cpConfig.ssid, softAP->ssid, sizeof(cpConfig.ssid));
    if (softAP->password)
    {
        strlcpy(cpConfig.password, softAP->password, sizeof(cpConfig.password));
    }
    cpConfig.channel = softAP->channel;
    cpConfig.start = provisioning->start;
    cpConfig.stop = provisioning->stop;
    cpConfig.httpReq = provisioning->httpReq;
    cpConfig.ctx = provisioning->ctx;
    err = startCaptivePortal();
    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Provisioning Wi-Fi lifecycle failed. Error: %s (0x%x).",
                 esp_err_to_name(err), err);
        return err;
    }
    if (recovery)
    {
        recoveryProvisioningActive = true;
        err = startRecoveryPortalTimeout();
        if (err != ESP_OK)
        {
            ESP_LOGE(TAG, "Failed to start the recovery provisioning timer. Error: %d.", err);
            stopCaptivePortal();
            esp_wifi_stop();
            return err;
        }
    }

    return ESP_OK;
}

bool wifiMgrIsProvisioningActive()
{
    AutoMutex lock(mtx);

    return cpActive;
}

void wifiMgrStopProvisioning()
{
    AutoMutex lock(mtx);
    esp_err_t err;

    stopCaptivePortal();
    err = esp_wifi_stop();
    if (err != ESP_OK && err != ESP_ERR_WIFI_NOT_STARTED)
    {
        ESP_LOGE(TAG, "Failed to stop provisioning Wi-Fi mode. Error: %d.", err);
    }
}

void wifiMgrDeinit()
{
    rundownProtWait(&rp);

    {
        AutoMutex lock(mtx);

        wifiMgrDeinitNoLock();
    }
}

bool wifiMgrIsProvisioned()
{
    AutoMutex lock(mtx);

    return provisioned;
}

bool wifiMgrDeleteConfig()
{
    AutoMutex lock(mtx);
    AutoRundownProtection rpLock(rp);
    esp_err_t err;

    if (!rpLock.acquired() || (!handler))
    {
        return false;
    }

    if (staTransitionPending && staTransitionTimer)
    {
        esp_timer_stop(staTransitionTimer);
        staTransitionPending = false;
    }
    stopStaConnectTimeout();
    staAutoConnectEnabled = false;

    err = esp_wifi_restore();
    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to erase the stored configuration. Error: %d.", err);
        return false;
    }

    provisioned = false;
    return true;
}

esp_err_t wifiMgrSetHostname(const char* hostname)
{
    AutoMutex lock(mtx);
    esp_err_t err;

    if (hostname && *hostname != 0 && (!isValidHostname(hostname)))
    {
        return ESP_ERR_INVALID_ARG;
    }

    err = (hostname && *hostname != 0) ? saveStoredHostname(hostname) : eraseStoredHostname();
    if (err != ESP_OK)
    {
        return err;
    }

    if (defNetIfWifiSta)
    {
        err = setNetifHostname(defNetIfWifiSta, hostname);
        if (err != ESP_OK)
        {
            return err;
        }
    }
    if (defNetIfWifiAp)
    {
        err = setNetifHostname(defNetIfWifiAp, hostname);
        if (err != ESP_OK)
        {
            return err;
        }
    }
    if (mdnsInitialized)
    {
        err = mdns_hostname_set((hostname && *hostname != 0) ? hostname : CONFIG_LWIP_LOCAL_HOSTNAME);
        if (err != ESP_OK)
        {
            return err;
        }
    }

    return ESP_OK;
}

esp_err_t wifiMgrGetHostname(char hostname[MAX_HOSTNAME_LEN + 1])
{
    AutoMutex lock(mtx);

    if (!hostname)
    {
        return ESP_ERR_INVALID_ARG;
    }
    return loadStoredHostnameOrDefault(hostname);
}

esp_err_t wifiMgrMdnsServiceAdd(const char* instanceName, const char* serviceType, const char* proto, uint16_t port, mdns_txt_item_t txt[],
                                size_t numItems)
{
    AutoMutex lock(mtx);

    if (!mdnsInitialized)
    {
        return ESP_ERR_INVALID_STATE;
    }
    return mdns_service_add(instanceName, serviceType, proto, port, txt, numItems);
}

esp_err_t wifiMgrMdnsServiceRemove(const char* serviceType, const char* proto)
{
    AutoMutex lock(mtx);

    if (!mdnsInitialized)
    {
        return ESP_ERR_INVALID_STATE;
    }
    return mdns_service_remove(serviceType, proto);
}

esp_err_t wifiMgrStoreSTA(const char* ssid, const char* password)
{
    AutoMutex lock(mtx);
    wifi_config_t staConfig;

    // Verify parameters
    if ((!ssid) || *ssid == 0 || strlen(ssid) >= sizeof(staConfig.sta.ssid))
    {
        return ESP_ERR_INVALID_ARG;
    }
    if (password && strlen(password) >= sizeof(staConfig.sta.password))
    {
        return ESP_ERR_INVALID_ARG;
    }

    if (!handler)
    {
        return ESP_ERR_INVALID_STATE;
    }

    // Build configuration
    memset(&staConfig, 0, sizeof(staConfig));
    strlcpy(reinterpret_cast<char*>(staConfig.sta.ssid), ssid, sizeof(staConfig.sta.ssid));
    if (password && password[0] != 0)
    {
        strlcpy(reinterpret_cast<char*>(staConfig.sta.password), password, sizeof(staConfig.sta.password));
        staConfig.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK; // In STA is the weakest auth mode accepted
    }
    else
    {
        staConfig.sta.threshold.authmode = WIFI_AUTH_OPEN;
    }
    staConfig.sta.scan_method = WIFI_ALL_CHANNEL_SCAN; // More thorough scanning
    staConfig.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    staConfig.sta.pmf_cfg.capable = true;
    staConfig.sta.pmf_cfg.required = false;

    ESP_RETURN_ON_ERROR(esp_wifi_set_storage(WIFI_STORAGE_FLASH), TAG, "Failed to select flash storage");
    ESP_RETURN_ON_ERROR(esp_wifi_set_config(WIFI_IF_STA, &staConfig), TAG, "Failed to configure STA mode");

    // Done
    provisioned = true;
    return ESP_OK;
}

esp_err_t wifiMgrStartSTA()
{
    AutoMutex lock(mtx);
    esp_err_t err;
    esp_timer_create_args_t timerArgs;

    // Check current state
    if (!handler)
    {
        return ESP_ERR_INVALID_STATE;
    }
    if (!provisioned)
    {
        return ESP_ERR_INVALID_STATE;
    }
    if (staTransitionPending)
    {
        return ESP_ERR_INVALID_STATE;
    }

    // Run delayed transitioner
    if (!staTransitionTimer)
    {
        memset(&timerArgs, 0, sizeof(timerArgs));
        timerArgs.callback = &staTransitionTimerCallback;
        timerArgs.dispatch_method = ESP_TIMER_TASK;
        timerArgs.name = "iotcomm-wifi_sta_sw";
        err = esp_timer_create(&timerArgs, &staTransitionTimer);
        if (err != ESP_OK)
        {
            ESP_LOGE(TAG, "Failed to create the STA transition timer. Error: %d.", err);
            return err;
        }
    }

    staTransitionPending = true;
    err = esp_timer_start_once(staTransitionTimer, STA_TRANSITION_DELAY_US);
    if (err != ESP_OK)
    {
        staTransitionPending = false;
        ESP_LOGE(TAG, "Failed to start the STA transition timer. Error: %d.", err);
        return err;
    }

    // Done
    return ESP_OK;
}

esp_err_t wifiMgrGetApIPAddress(uint8_t ip[4])
{
    AutoMutex lock(mtx);

    if (!(handler && cpHttpServer))
    {
        memset(ip, 0, 4);
        return ESP_ERR_INVALID_STATE;
    }

    memcpy(ip, cpDnsIP, 4);
    return ESP_OK;
}

static void wifiMgrDeinitNoLock()
{
    if (staTransitionTimer)
    {
        esp_timer_stop(staTransitionTimer);
        esp_timer_delete(staTransitionTimer);
        staTransitionTimer = nullptr;
    }
    if (staConnectTimeoutTimer)
    {
        esp_timer_stop(staConnectTimeoutTimer);
        esp_timer_delete(staConnectTimeoutTimer);
        staConnectTimeoutTimer = nullptr;
    }
    if (recoveryPortalTimeoutTimer)
    {
        esp_timer_stop(recoveryPortalTimeoutTimer);
        esp_timer_delete(recoveryPortalTimeoutTimer);
        recoveryPortalTimeoutTimer = nullptr;
    }
    staTransitionPending = false;
    staAutoConnectEnabled = false;
    recoveryProvisioningActive = false;

    if (mdnsInitialized)
    {
        mdns_free();
        mdnsInitialized = false;
    }

    if (handler != nullptr)
    {
        stopCaptivePortal();

        esp_event_handler_unregister(WIFI_EVENT, ESP_EVENT_ANY_ID, &onEvent);
        esp_event_handler_unregister(IP_EVENT, IP_EVENT_STA_GOT_IP, &onEvent);
        esp_event_handler_unregister(IP_EVENT, IP_EVENT_GOT_IP6, &onEvent);
        esp_event_handler_unregister(WifiMgrEventBase, ESP_EVENT_ANY_ID, &onManagerEvent);

        esp_wifi_disconnect();
        esp_wifi_stop();

        if (defNetIfWifiAp)
        {
            esp_netif_destroy_default_wifi(defNetIfWifiAp);
            defNetIfWifiAp = nullptr;
        }
        if (defNetIfWifiSta)
        {
            esp_netif_destroy_default_wifi(defNetIfWifiSta);
            defNetIfWifiSta = nullptr;
        }

        esp_wifi_deinit();

        handler = nullptr;
        handlerCtx = nullptr;
    }

    maxWifiPower = 0.0f;
    staConnectTimeoutMs = 0;
    recoveryPortalTimeoutMs = 0;
    memset(&cpConfig, 0, sizeof(cpConfig));
    connected = false;
    provisioned = false;

    rundownProtInit(&rp);
}

static esp_err_t initNetworkAndProvisioning(WifiMgrConfig_t* config)
{
    wifi_init_config_t cfg;
    wifi_config_t staConfig;
    char hostname[MAX_HOSTNAME_LEN + 1];
    esp_err_t err;

    // Initialize network interface engine
    ESP_RETURN_ON_ERROR(esp_netif_init(), TAG, "Failed to initialize the TCP/IP stack");

    // Create default event loop if not done yet
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE)
    {
        ESP_LOGE(TAG, "Failed to create the default event loop. Error: %d.", err);
        return err;
    }

    ESP_RETURN_ON_ERROR(mdns_init(), TAG, "Failed to initialize mDNS");
    mdnsInitialized = true;

    err = loadStoredHostnameOrDefault(hostname);
    if (err != ESP_OK && err != ESP_ERR_NOT_FOUND)
    {
        ESP_LOGE(TAG, "Failed to read the configured hostname. Error: %d.", err);
        return err;
    }
    ESP_RETURN_ON_ERROR(mdns_hostname_set(hostname), TAG, "Failed to set the initial mDNS hostname");

    // Create default interfaces
    defNetIfWifiSta = esp_netif_create_default_wifi_sta();
    ESP_RETURN_ON_FALSE(defNetIfWifiSta, ESP_FAIL, TAG, "Failed to create the default STA interface");
    ESP_RETURN_ON_ERROR(setNetifHostname(defNetIfWifiSta, hostname), TAG, "Failed to set the initial STA hostname");

    defNetIfWifiAp = esp_netif_create_default_wifi_ap();
    ESP_RETURN_ON_FALSE(defNetIfWifiAp, ESP_FAIL, TAG, "Failed to create the default AP interface");
    ESP_RETURN_ON_ERROR(setNetifHostname(defNetIfWifiAp, hostname), TAG, "Failed to set the initial AP hostname");
    ESP_RETURN_ON_ERROR(setCustomAddressInAP(defNetIfWifiAp), TAG, "Failed to configure a custom IP address for the AP interface");

    // Register event handlers
    ESP_RETURN_ON_ERROR(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &onEvent, nullptr), TAG,
                        "Failed to register the event handler");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &onEvent, nullptr), TAG,
                        "Failed to register the IPv4 event handler");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(IP_EVENT, IP_EVENT_GOT_IP6, &onEvent, nullptr), TAG,
                        "Failed to register the IPv6 event handler");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(WifiMgrEventBase, ESP_EVENT_ANY_ID, &onManagerEvent, nullptr), TAG,
                        "Failed to register the internal event handler");

    // Initialize Wi-Fi engine
    cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_RETURN_ON_ERROR(esp_wifi_init(&cfg), TAG, "Failed to initialize the driver");
    ESP_RETURN_ON_ERROR(esp_wifi_set_storage(WIFI_STORAGE_FLASH), TAG, "Failed to select flash storage");

    // Get stored configuration
    memset(&staConfig, 0, sizeof(staConfig));
    provisioned = false;
    ESP_RETURN_ON_ERROR(esp_wifi_get_config(WIFI_IF_STA, &staConfig), TAG, "Failed to read the stored STA configuration");
    provisioned = staConfig.sta.ssid[0] != 0;

    maxWifiPower = config->maxWifiPower;

    if (provisioned)
    {
        ESP_LOGI(TAG, "Stored credentials were found; starting STA mode.");
        ESP_RETURN_ON_ERROR(esp_wifi_set_mode(WIFI_MODE_STA), TAG, "Failed to set STA mode");
        staAutoConnectEnabled = true;
        ESP_RETURN_ON_ERROR(esp_wifi_start(), TAG, "Failed to start the interface");
        if (!connected)
        {
            ESP_RETURN_ON_ERROR(startStaConnectTimeout(), TAG, "Failed to start the STA connection timeout");
        }

        // Set the maximum transmit power
        ESP_RETURN_ON_ERROR(setWifiTxPower(maxWifiPower), TAG, "Failed to set TX power");
    }
    else
    {
        ESP_LOGI(TAG, "No stored credentials were found; provisioning is required.");
        postManagerEvent(WifiMgrInternalEventProvisioningRequired);
    }

    ESP_RETURN_ON_ERROR(esp_wifi_set_ps(WIFI_PS_NONE), TAG, "Failed to disable power saving");

    // Done
    return ESP_OK;
}

static esp_err_t setNetifHostname(esp_netif_t* netIf, const char* hostname)
{
    const char* effectiveHostname = (hostname && *hostname != 0) ? hostname : CONFIG_LWIP_LOCAL_HOSTNAME;

    return esp_netif_set_hostname(netIf, effectiveHostname);
}

static esp_err_t startCaptivePortal()
{
    wifi_config_t apConfig;
    httpd_config_t serverConfig;
    httpd_uri_t catchAllHandler;
    esp_err_t err;

    ESP_LOGD(TAG, "Provisioning startup: configuring SoftAP.");
    memset(&apConfig, 0, sizeof(apConfig));
    strlcpy(reinterpret_cast<char*>(apConfig.ap.ssid), cpConfig.ssid, sizeof(apConfig.ap.ssid));
    if (cpConfig.password[0] != 0)
    {
        strlcpy(reinterpret_cast<char*>(apConfig.ap.password), cpConfig.password, sizeof(apConfig.ap.password));
        apConfig.ap.authmode = WIFI_AUTH_WPA2_PSK;
    }
    else
    {
        apConfig.ap.authmode = WIFI_AUTH_OPEN;
    }
    apConfig.ap.channel = cpConfig.channel ? cpConfig.channel : 1;
    apConfig.ap.max_connection = 8;
    apConfig.ap.pairwise_cipher = WIFI_CIPHER_TYPE_CCMP;
    apConfig.ap.ftm_responder = false;
    apConfig.ap.pmf_cfg.capable = true;
    apConfig.ap.pmf_cfg.required = false;
    apConfig.ap.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;

    err = esp_wifi_set_mode(WIFI_MODE_APSTA);
    if (err != ESP_OK)
    {
        return logProvisioningStartupStep("set AP+STA mode", err);
    }
    err = esp_wifi_set_config(WIFI_IF_AP, &apConfig);
    if (err != ESP_OK)
    {
        return logProvisioningStartupStep("configure SoftAP", err);
    }
    err = esp_wifi_start();
    if (err != ESP_OK)
    {
        return logProvisioningStartupStep("start Wi-Fi", err);
    }
    err = setWifiTxPower(maxWifiPower);
    if (err != ESP_OK)
    {
        return logProvisioningStartupStep("set Wi-Fi transmit power", err);
    }
    err = captivePortalSetupDhcpUrl();
    if (err != ESP_OK)
    {
        return logProvisioningStartupStep("configure captive DHCP URI", err);
    }
    err = captivePortalSetupDns();
    if (err != ESP_OK)
    {
        return logProvisioningStartupStep("start captive DNS", err);
    }

    cpHttpReqHandler = cpConfig.httpReq;
    cpDeinitHandler = cpConfig.stop;
    cpHandlerCtx = cpConfig.ctx;

    ESP_LOGD(TAG, "Provisioning startup: initializing portal application.");
    err = cpConfig.start ? cpConfig.start(cpConfig.ctx) : ESP_OK;
    if (err != ESP_OK)
    {
        stopCaptivePortal();
        return logProvisioningStartupStep("initialize portal application", err);
    }

    ESP_LOGD(TAG, "Provisioning startup: starting HTTP server.");
    serverConfig = HTTPD_DEFAULT_CONFIG();
    serverConfig.uri_match_fn = httpd_uri_match_wildcard;
    err = httpd_start(&cpHttpServer, &serverConfig);
    if (err == ESP_OK)
    {
        memset(&catchAllHandler, 0, sizeof(catchAllHandler));
        catchAllHandler.uri = "/*";
        catchAllHandler.method = static_cast<httpd_method_t>(HTTP_ANY);
        catchAllHandler.handler = captivePortalCatchAllHandler;
        err = httpd_register_uri_handler(cpHttpServer, &catchAllHandler);
    }
    if (err != ESP_OK)
    {
        stopCaptivePortal();
        return logProvisioningStartupStep("start or configure HTTP server", err);
    }

    cpActive = true;
    ESP_LOGD(TAG, "Provisioning startup completed; notifying the manager.");
    postManagerEvent(WifiMgrInternalEventProvisioningStarted);
    return ESP_OK;
}

static esp_err_t startStaConnectTimeout()
{
    esp_err_t err;
    esp_timer_create_args_t timerArgs;

    if (staConnectTimeoutMs == 0)
    {
        return ESP_OK;
    }
    if (!staConnectTimeoutTimer)
    {
        memset(&timerArgs, 0, sizeof(timerArgs));
        timerArgs.callback = &staConnectTimeoutTimerCallback;
        timerArgs.dispatch_method = ESP_TIMER_TASK;
        timerArgs.name = "iotcomm-wifi_timeout";
        err = esp_timer_create(&timerArgs, &staConnectTimeoutTimer);
        if (err != ESP_OK)
        {
            return err;
        }
    }
    esp_timer_stop(staConnectTimeoutTimer);
    return esp_timer_start_once(staConnectTimeoutTimer, static_cast<uint64_t>(staConnectTimeoutMs) * 1000);
}

static void stopStaConnectTimeout()
{
    if (staConnectTimeoutTimer)
    {
        esp_timer_stop(staConnectTimeoutTimer);
    }
}

static esp_err_t startRecoveryPortalTimeout()
{
    esp_err_t err;
    esp_timer_create_args_t timerArgs;

    if (!recoveryPortalTimeoutTimer)
    {
        memset(&timerArgs, 0, sizeof(timerArgs));
        timerArgs.callback = &recoveryPortalTimeoutTimerCallback;
        timerArgs.dispatch_method = ESP_TIMER_TASK;
        timerArgs.name = "iotcomm-wifi_recovery";
        err = esp_timer_create(&timerArgs, &recoveryPortalTimeoutTimer);
        if (err != ESP_OK)
        {
            return err;
        }
    }
    esp_timer_stop(recoveryPortalTimeoutTimer);
    return esp_timer_start_once(recoveryPortalTimeoutTimer, static_cast<uint64_t>(recoveryPortalTimeoutMs) * 1000);
}

static void stopRecoveryPortalTimeout()
{
    if (recoveryPortalTimeoutTimer)
    {
        esp_timer_stop(recoveryPortalTimeoutTimer);
    }
    recoveryProvisioningActive = false;
}

static void staConnectTimeoutTimerCallback(void* arg)
{
    AutoRundownProtection rpLock(rp);

    if (rpLock.acquired())
    {
        postManagerEvent(WifiMgrInternalEventProvisioningRequired);
    }
}

static void recoveryPortalTimeoutTimerCallback(void* arg)
{
    AutoRundownProtection rpLock(rp);

    if (rpLock.acquired())
    {
        postManagerEvent(WifiMgrInternalEventRecoveryProvisioningTimeout);
    }
}

static void postManagerEvent(wifi_mgr_internal_event_t event)
{
    esp_err_t err;

    err = esp_event_post(WifiMgrEventBase, event, nullptr, 0, 0);
    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to post internal event %d. Error: %s (0x%x).",
                 event, esp_err_to_name(err), err);
    }
    else
    {
        ESP_LOGD(TAG, "Posted internal event %d.", event);
    }
}

static esp_err_t logProvisioningStartupStep(const char* step, esp_err_t err)
{
    ESP_LOGE(TAG, "Provisioning startup failed while attempting to %s. Error: %s (0x%x).",
             step, esp_err_to_name(err), err);
    return err;
}

static void onManagerEvent(void* arg, esp_event_base_t eventBase, int32_t eventId, void* eventData)
{
    WifiMgrEventHandler_t eventHandler;
    void* eventHandlerCtx;
    esp_err_t err;
    AutoRundownProtection rpLock(rp);

    if (!rpLock.acquired())
    {
        return;
    }
    switch (eventId)
    {
        case WifiMgrInternalEventStartSta:
            performStaModeTransition();
            break;

        case WifiMgrInternalEventProvisioningRequired:
            {
                AutoMutex lock(mtx);

                if (staAutoConnectEnabled && (!connected))
                {
                    staAutoConnectEnabled = false;
                    stopStaConnectTimeout();
                    esp_wifi_disconnect();
                    err = esp_wifi_stop();
                    if (err != ESP_OK && err != ESP_ERR_WIFI_NOT_STARTED)
                    {
                        ESP_LOGE(TAG, "Failed to stop STA mode for provisioning. Error: %d.", err);
                        return;
                    }
                }

                eventHandler = handler;
                eventHandlerCtx = handlerCtx;
            }
            if (eventHandler)
            {
                eventHandler(WifiMgrEventProvisioningRequired, eventHandlerCtx);
            }
            break;

        case WifiMgrInternalEventProvisioningStarted:
        case WifiMgrInternalEventProvisioningStopped:
            {
                AutoMutex lock(mtx);

                eventHandler = handler;
                eventHandlerCtx = handlerCtx;
            }
            if (eventHandler)
            {
                eventHandler(eventId == WifiMgrInternalEventProvisioningStarted ? WifiMgrEventProvisioningStarted
                                                                                : WifiMgrEventProvisioningStopped,
                             eventHandlerCtx);
            }
            break;

        case WifiMgrInternalEventRecoveryProvisioningTimeout:
            {
                bool startSta = false;

                {
                    AutoMutex lock(mtx);

                    if (recoveryProvisioningActive && cpActive && provisioned && !staTransitionPending)
                    {
                        stopRecoveryPortalTimeout();
                        startSta = true;
                    }
                }
                if (startSta)
                {
                    ESP_LOGI(TAG, "Recovery provisioning window expired; returning to STA mode.");
                    err = wifiMgrStartSTA();
                    if (err != ESP_OK)
                    {
                        ESP_LOGE(TAG, "Failed to return to STA mode after recovery provisioning. Error: %d.", err);
                    }
                }
            }
            break;
    }
}

static void onEvent(void* arg, esp_event_base_t eventBase, int32_t eventId, void* eventData)
{
    if (eventBase == WIFI_EVENT)
    {
        switch (eventId)
        {
            case WIFI_EVENT_STA_START:
                {
                    bool shouldConnect;
                    AutoRundownProtection rpLock(rp);

                    shouldConnect = false;
                    if (rpLock.acquired())
                    {
                        AutoMutex lock(mtx);

                        shouldConnect = provisioned && staAutoConnectEnabled;
                    }
                    if (shouldConnect)
                    {
                        esp_wifi_connect();
                    }
                }
                break;

            case WIFI_EVENT_STA_DISCONNECTED:
                {
                    AutoRundownProtection rpLock(rp);
                    wifi_event_sta_disconnected_t* event;
                    WifiMgrEventHandler_t eventHandler;
                    void* eventHandlerCtx;
                    WifiMgrEvent_t notifyEvent;
                    bool shouldNotify;
                    bool shouldReconnect;
                    esp_err_t err;

                    event = static_cast<wifi_event_sta_disconnected_t*>(eventData);
                    eventHandler = nullptr;
                    eventHandlerCtx = nullptr;
                    notifyEvent = WifiMgrEventDisconnected;
                    shouldNotify = false;
                    shouldReconnect = false;
                    if (!event)
                    {
                        return;
                    }

                    ESP_LOGI(TAG, "Disconnected (reason=%u, rssi=%d); reconnecting to the configured access point.", event->reason,
                             event->rssi);

                    if (rpLock.acquired())
                    {
                        AutoMutex lock(mtx);

                        if (provisioned && staAutoConnectEnabled)
                        {
                            if (connected)
                            {
                                connected = false;
                                notifyEvent = WifiMgrEventDisconnected;
                                shouldNotify = true;
                                err = startStaConnectTimeout();
                                if (err != ESP_OK)
                                {
                                    ESP_LOGE(TAG, "Failed to start the STA connection timeout after disconnect. Error: %d.", err);
                                }
                            }
                            else if (event->reason == WIFI_REASON_AUTH_FAIL)
                            {
                                notifyEvent = WifiMgrEventAuthenticationFailed;
                                shouldNotify = true;
                            }
                            eventHandler = handler;
                            eventHandlerCtx = handlerCtx;
                            shouldReconnect = true;
                        }
                    }
                    if (shouldNotify && eventHandler)
                    {
                        eventHandler(notifyEvent, eventHandlerCtx);
                    }
                    if (shouldReconnect)
                    {
                        esp_wifi_connect();
                    }
                }
                break;

            case WIFI_EVENT_AP_START:
                ESP_LOGI(TAG, "Access point started.");
                break;

            case WIFI_EVENT_AP_STOP:
                ESP_LOGI(TAG, "Access point stopped.");
                break;
        }
    }
    else if (eventBase == IP_EVENT)
    {
        switch (eventId)
        {
            case IP_EVENT_STA_GOT_IP:
                {
                    ip_event_got_ip_t* event;
                    WifiMgrEventHandler_t eventHandler;
                    void* eventHandlerCtx;
                    bool shouldNotify;
                    AutoRundownProtection rpLock(rp);

                    event = static_cast<ip_event_got_ip_t*>(eventData);
                    eventHandler = nullptr;
                    eventHandlerCtx = nullptr;
                    shouldNotify = false;
                    if (!event)
                    {
                        return;
                    }

                    ESP_LOGI(TAG, "Connected; acquired IPv4 address " IPSTR ".", IP2STR(&event->ip_info.ip));
                    if (rpLock.acquired())
                    {
                        AutoMutex lock(mtx);

                        stopStaConnectTimeout();
                        // Keep automatic reconnects active after the initial connection succeeds.
                        if (!connected)
                        {
                            connected = true;
                            eventHandler = handler;
                            eventHandlerCtx = handlerCtx;
                            shouldNotify = true;
                        }
                    }
                    if (shouldNotify && eventHandler)
                    {
                        eventHandler(WifiMgrEventConnected, eventHandlerCtx);
                    }
                }
                break;

            case IP_EVENT_GOT_IP6:
                {
                    ip_event_got_ip6_t* event;
                    WifiMgrEventHandler_t eventHandler;
                    void* eventHandlerCtx;
                    bool shouldNotify;
                    AutoRundownProtection rpLock(rp);

                    event = static_cast<ip_event_got_ip6_t*>(eventData);
                    eventHandler = nullptr;
                    eventHandlerCtx = nullptr;
                    shouldNotify = false;
                    if (!event)
                    {
                        return;
                    }

                    ESP_LOGI(TAG, "Connected; acquired IPv6 address " IPV6STR ".", IPV62STR(event->ip6_info.ip));
                    if (rpLock.acquired())
                    {
                        AutoMutex lock(mtx);

                        stopStaConnectTimeout();
                        // Keep automatic reconnects active after the initial connection succeeds.
                        if (!connected)
                        {
                            connected = true;
                            eventHandler = handler;
                            eventHandlerCtx = handlerCtx;
                            shouldNotify = true;
                        }
                    }
                    if (shouldNotify && eventHandler)
                    {
                        eventHandler(WifiMgrEventConnected, eventHandlerCtx);
                    }
                }
                break;
        }
    }
}

static void staTransitionTimerCallback(void* arg)
{
    AutoRundownProtection rpLock(rp);

    if (rpLock.acquired())
    {
        postManagerEvent(WifiMgrInternalEventStartSta);
    }
}

static void performStaModeTransition()
{
    AutoMutex lock(mtx);
    char hostname[MAX_HOSTNAME_LEN + 1];
    esp_err_t err;

    staTransitionPending = false;
    staAutoConnectEnabled = false;

    ESP_LOGI(TAG, "Switching from provisioning SoftAP mode to STA mode.");

    stopCaptivePortal();

    err = esp_wifi_stop();
    if (err != ESP_OK && err != ESP_ERR_WIFI_NOT_STARTED)
    {
        ESP_LOGE(TAG, "Failed to stop the interface before switching to STA mode. Error: %d.", err);
        return;
    }

    err = esp_wifi_set_mode(WIFI_MODE_STA);
    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to switch to STA mode. Error: %d.", err);
        return;
    }

    err = loadStoredHostnameOrDefault(hostname);
    if (err != ESP_OK && err != ESP_ERR_NOT_FOUND)
    {
        ESP_LOGE(TAG, "Failed to read the STA hostname before switching modes. Error: %d.", err);
        return;
    }

    err = setNetifHostname(defNetIfWifiSta, hostname);
    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to set the STA hostname before switching modes. Error: %d.", err);
        return;
    }

    staAutoConnectEnabled = true;
    err = esp_wifi_start();
    if (err != ESP_OK)
    {
        staAutoConnectEnabled = false;
        ESP_LOGE(TAG, "Failed to start STA mode. Error: %d.", err);
    }
    else if (!connected)
    {
        err = startStaConnectTimeout();
        if (err != ESP_OK)
        {
            ESP_LOGE(TAG, "Failed to start the STA connection timeout. Error: %d.", err);
        }
    }

    err = setWifiTxPower(maxWifiPower);
    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Failed to set TX power. Error: %d.", err);
    }
}

static esp_err_t setWifiTxPower(float power)
{
    int8_t maxTxPower;

    if (power < 0.0001)
    {
        return ESP_OK;
    }

    // Set the maximum transmit power (34 * 0.25 dBm = 8.5 dBm)
    if (power < 8.0f)
    {
        maxTxPower = 32;
    }
    else if (power > 20.0f)
    {
        maxTxPower = 80;
    }
    else
    {
        maxTxPower = static_cast<int8_t>(power * 4.0f + 0.0001f);
    }
    return esp_wifi_set_max_tx_power(maxTxPower);
}

static esp_err_t loadStoredHostnameOrDefault(char hostname[MAX_HOSTNAME_LEN + 1])
{
    NVSStorage storage(NVSNamespace);
    lightstd::string value;
    esp_err_t err;

    hostname[0] = 0;

    err = storage.readStr(NVSKeyHostname, value);
    if (err == ESP_OK)
    {
        if (value.length() != 0 && value.length() <= MAX_HOSTNAME_LEN && isValidHostname(value.c_str()))
        {
            strlcpy(hostname, value.c_str(), MAX_HOSTNAME_LEN + 1);
        }
        else
        {
            err = ESP_ERR_INVALID_RESPONSE;
        }
    }
    if (err != ESP_OK)
    {
        strlcpy(hostname, CONFIG_LWIP_LOCAL_HOSTNAME, MAX_HOSTNAME_LEN + 1);
    }
    return err;
}

static esp_err_t saveStoredHostname(const char* hostname)
{
    NVSStorage storage(NVSNamespace);
    esp_err_t err;

    if (!hostname || hostname[0] == 0)
    {
        return eraseStoredHostname();
    }
    if (!isValidHostname(hostname))
    {
        return ESP_ERR_INVALID_ARG;
    }

    err = storage.writeStr(NVSKeyHostname, hostname);
    if (err != ESP_OK)
    {
        return err;
    }

    return storage.commit();
}

static esp_err_t eraseStoredHostname()
{
    NVSStorage storage(NVSNamespace);
    esp_err_t err;

    err = storage.erase(NVSKeyHostname);
    if (err != ESP_OK)
    {
        return err;
    }

    return storage.commit();
}

static esp_err_t setCustomAddressInAP(esp_netif_t* netIf)
{
    esp_err_t err;

    err = esp_netif_dhcps_stop(netIf);
    if (err == ESP_OK)
    {
        esp_netif_ip_info_t ipInfo;

        memset(&ipInfo, 0, sizeof(ipInfo));
        ipInfo.ip.addr = ESP_IP4TOADDR(4, 3, 2, 1);
        ipInfo.gw.addr = ESP_IP4TOADDR(4, 3, 2, 1);
        ipInfo.netmask.addr = ESP_IP4TOADDR(255, 0, 0, 0);
        err = esp_netif_set_ip_info(netIf, &ipInfo);
    }
    if (err == ESP_OK)
    {
        esp_netif_dns_info_t dnsInfo;
        uint8_t opt = 1;

        memset(&dnsInfo, 0, sizeof(dnsInfo));
        dnsInfo.ip.type = ESP_IPADDR_TYPE_V4;
        dnsInfo.ip.u_addr.ip4.addr = ESP_IP4TOADDR(4, 3, 2, 1);
        err = esp_netif_set_dns_info(netIf, ESP_NETIF_DNS_MAIN, &dnsInfo);
        if (err == ESP_OK)
        {
            err = esp_netif_dhcps_option(netIf, ESP_NETIF_OP_SET, ESP_NETIF_DOMAIN_NAME_SERVER, &opt, sizeof(opt));
        }
    }
    if (err == ESP_OK)
    {
        dhcps_lease_t dhcpLease;

        memset(&dhcpLease, 0, sizeof(dhcpLease));
        dhcpLease.enable = true;
        IP4_ADDR(&dhcpLease.start_ip, 4, 3, 2, 2);
        IP4_ADDR(&dhcpLease.end_ip, 4, 3, 2, 100);
        err = esp_netif_dhcps_option(netIf, ESP_NETIF_OP_SET, ESP_NETIF_REQUESTED_IP_ADDRESS, &dhcpLease, sizeof(dhcpLease));
    }

    if (err == ESP_OK)
    {
        err = esp_netif_dhcps_start(netIf);
    }

    return err;
}

static esp_err_t captivePortalSetupDhcpUrl()
{
    esp_netif_t* netIf;
    esp_netif_ip_info_t ipInfo;
    char ipAddr[16];
    esp_err_t err;

    netIf = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
    if (!netIf)
    {
        return ESP_FAIL;
    }
    err = esp_netif_get_ip_info(netIf, &ipInfo);
    if (err != ESP_OK)
    {
        return err;
    }

    inet_ntoa_r(ipInfo.ip.addr, ipAddr, 16);
    strlcpy(cpDhcpUri, "http://", sizeof(cpDhcpUri));
    strlcat(cpDhcpUri, ipAddr, sizeof(cpDhcpUri));

    err = esp_netif_dhcps_stop(netIf);
    if (err == ESP_OK)
    {
        err = esp_netif_dhcps_option(netIf, ESP_NETIF_OP_SET, ESP_NETIF_CAPTIVEPORTAL_URI, cpDhcpUri, strlen(cpDhcpUri));
        if (err == ESP_OK)
        {
            err = esp_netif_dhcps_start(netIf);
        }
    }
    if (err != ESP_OK)
    {
        return err;
    }

    return err;
}

static esp_err_t captivePortalSetupDns()
{
    esp_netif_t* netIf;
    esp_netif_ip_info_t ipInfo;
    sockaddr_in addr;
    esp_err_t err;

    netIf = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
    if (!netIf)
    {
        return ESP_FAIL;
    }
    err = esp_netif_get_ip_info(netIf, &ipInfo);
    if (err != ESP_OK)
    {
        return err;
    }

    {
        AutoMutex lock(cpDnsMtx);

        cpDnsIP[0] = esp_ip4_addr1(&ipInfo.ip);
        cpDnsIP[1] = esp_ip4_addr2(&ipInfo.ip);
        cpDnsIP[2] = esp_ip4_addr3(&ipInfo.ip);
        cpDnsIP[3] = esp_ip4_addr4(&ipInfo.ip);
    }

    cpDnsSocket = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);
    if (cpDnsSocket < 0)
    {
        ESP_LOGE(TAG, "Failed to create the DNS socket.");
        return ESP_FAIL;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(cpDnsSocket, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0)
    {
        ESP_LOGE(TAG, "Failed to bind the DNS socket.");
        close(cpDnsSocket);
        cpDnsSocket = -1;
        return ESP_FAIL;
    }

    cpDnsTask = taskCreate(cpDnsServerTask, "cp_dns_server", 4096, nullptr, 4, tskNO_AFFINITY);
    if (!cpDnsTask)
    {
        ESP_LOGE(TAG, "Failed to start the DNS server.");
        close(cpDnsSocket);
        cpDnsSocket = -1;
        return ESP_ERR_NO_MEM;
    }

    return ESP_OK;
}

static esp_err_t captivePortalCatchAllHandler(httpd_req_t* req)
{
    if (!cpHttpReqHandler)
    {
        return ESP_FAIL;
    }

    return cpHttpReqHandler(req, cpHandlerCtx);
}

static void cpDnsServerTask(Task_t task, void* arg)
{
    uint8_t rxBuffer[512];

    taskSignalContinue(task);

    while (!taskShouldQuit(task))
    {
        sockaddr_in srcAddr = {};
        socklen_t srcAddrLen = sizeof(srcAddr);
        uint8_t dnsIP[4];
        int dnsSocket;
        int len;
        int idx;
        uint8_t labelLen;

        {
            AutoMutex lock(cpDnsMtx);

            dnsSocket = cpDnsSocket;
            memcpy(dnsIP, cpDnsIP, sizeof(dnsIP));
        }
        if (dnsSocket < 0)
        {
            break;
        }

        len = recvfrom(dnsSocket, rxBuffer, sizeof(rxBuffer), 0, reinterpret_cast<sockaddr*>(&srcAddr), &srcAddrLen);

        if (taskShouldQuit(task))
        {
            break;
        }
        if (len < 0)
        {
            continue;
        }
        if (len < 12)
        {
            continue;
        }

        rxBuffer[2] |= 0x80;
        rxBuffer[3] |= 0x80;
        rxBuffer[7] = 1;

        idx = 12;
        while (idx < len && rxBuffer[idx] != 0)
        {
            labelLen = rxBuffer[idx];
            if (labelLen > 63 || static_cast<int>(labelLen) + 1 > len - idx)
            {
                break;
            }
            idx += static_cast<int>(labelLen) + 1;
        }
        if (idx >= len || rxBuffer[idx] != 0 || idx + 5 > len)
        {
            continue;
        }
        idx += 5;
        if (idx + 16 > static_cast<int>(sizeof(rxBuffer)))
        {
            continue;
        }

        rxBuffer[idx++] = 0xC0;
        rxBuffer[idx++] = 0x0C;
        rxBuffer[idx++] = 0x00;
        rxBuffer[idx++] = 0x01;
        rxBuffer[idx++] = 0x00;
        rxBuffer[idx++] = 0x01;
        rxBuffer[idx++] = 0x00;
        rxBuffer[idx++] = 0x00;
        rxBuffer[idx++] = 0x00;
        rxBuffer[idx++] = 0x3C;
        rxBuffer[idx++] = 0x00;
        rxBuffer[idx++] = 0x04;
        rxBuffer[idx++] = dnsIP[0];
        rxBuffer[idx++] = dnsIP[1];
        rxBuffer[idx++] = dnsIP[2];
        rxBuffer[idx++] = dnsIP[3];

        sendto(dnsSocket, rxBuffer, idx, 0, reinterpret_cast<sockaddr*>(&srcAddr), srcAddrLen);
    }
}

static void stopCaptivePortal()
{
    int dnsSocketToClose = -1;
    bool wasActive = cpActive;

    stopRecoveryPortalTimeout();

    if (cpHttpServer)
    {
        httpd_stop(cpHttpServer);
        cpHttpServer = nullptr;
    }

    {
        AutoMutex lock(cpDnsMtx);

        dnsSocketToClose = cpDnsSocket;
        cpDnsSocket = -1;
    }

    if (cpDnsTask)
    {
        if (dnsSocketToClose >= 0)
        {
            close(dnsSocketToClose);
        }

        taskJoin(cpDnsTask);
        cpDnsTask = nullptr;
    }
    else if (dnsSocketToClose >= 0)
    {
        close(dnsSocketToClose);
    }

    {
        AutoMutex lock(cpDnsMtx);

        memset(cpDnsIP, 0, sizeof(cpDnsIP));
    }
    memset(cpDhcpUri, 0, sizeof(cpDhcpUri));

    if (cpDeinitHandler)
    {
        cpDeinitHandler(cpHandlerCtx);
    }
    cpDeinitHandler = nullptr;
    cpHttpReqHandler = nullptr;
    cpHandlerCtx = nullptr;
    cpActive = false;

    if (wasActive)
    {
        postManagerEvent(WifiMgrInternalEventProvisioningStopped);
    }
}
