use std::path::PathBuf;

use crate::manifest::ReleaseManifest;
use crate::paths::HomeLayout;

pub const DEFAULT_OPENHANDS_PROJECT: &str = "grimsel-openhands";
pub const DEFAULT_GRIMSEL_PROJECT: &str = "grimsel";
pub const DEFAULT_OPENHANDS_PARALLEL_PROJECT: &str = "grimsel-openhands-parallel";
pub const DEFAULT_OPENHANDS_BACKEND_PROJECT: &str = "grimsel-openhands-backend";

#[derive(Debug, Clone)]
pub struct GrimselStackParams<'a> {
    pub layout: &'a HomeLayout,
    pub manifest: &'a ReleaseManifest,
    pub local_images: bool,
    pub grimsel_port: u16,
    pub gateway_port: u16,
    pub analyzer_port: u16,
}

#[derive(Debug, Clone)]
pub struct OpenHandsStackParams<'a> {
    pub layout: &'a HomeLayout,
    pub manifest: &'a ReleaseManifest,
    pub local_images: bool,
    pub openhands_port: u16,
    pub grimsel_port: u16,
    pub gateway_port: u16,
    pub analyzer_port: u16,
    /// When `true`, embeds Grimsel (`dbox-server`, `analyzer-service`, `web`, `gateway`)
    /// in the same stack on `grimsel-net`. When `false`, connects to an existing Grimsel instance.
    pub include_grimsel: bool,
    /// Optional explicit OpenHands state directory override (used for `--in-place` switch).
    pub openhands_state_dir: Option<PathBuf>,
    /// Optional explicit proxy container name prefix to avoid collisions in parallel mode.
    pub service_suffix: Option<&'a str>,
}

fn yaml_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

fn cors_origins(gateway_port: u16, openhands_port: Option<u16>) -> String {
    let mut origins = vec![
        format!("http://127.0.0.1:{gateway_port}"),
        format!("http://localhost:{gateway_port}"),
        "http://127.0.0.1:5173".to_string(),
        "http://localhost:5173".to_string(),
        "http://127.0.0.1:3000".to_string(),
        "http://localhost:3000".to_string(),
    ];
    if let Some(oh_port) = openhands_port
        && oh_port != 3000
    {
        origins.push(format!("http://127.0.0.1:{oh_port}"));
        origins.push(format!("http://localhost:{oh_port}"));
    }
    origins.join(",")
}

fn render_grimsel_services(
    layout: &HomeLayout,
    manifest: &ReleaseManifest,
    local_images: bool,
    grimsel_port: u16,
    gateway_port: u16,
    analyzer_port: u16,
    openhands_port: Option<u16>,
) -> String {
    let server_img = manifest.images.grimsel_server.resolved(local_images);
    let web_img = manifest.images.grimsel_web.resolved(local_images);
    let analyzer_img = manifest
        .images
        .grimsel_analyzer_service
        .resolved(local_images);
    let nginx_img = manifest.images.nginx_gateway.resolved(local_images);

    let registry_host = layout.registry_path().to_string_lossy().into_owned();
    let policies_host = layout.policies_dir().to_string_lossy().into_owned();
    let nginx_host = layout.nginx_conf_path().to_string_lossy().into_owned();
    let ext_serve_host = layout
        .openhands_extensions_serve_dir()
        .to_string_lossy()
        .into_owned();
    let cors = cors_origins(gateway_port, openhands_port);

    format!(
        r#"  dbox-server:
    image: {server_img_q}
    env_file:
      - ../../credentials.env
    command:
      - --listen
      - 0.0.0.0:8080
      - --db
      - /data/dbox-pdp.redb
      - --registry
      - /etc/dbox/registry.toml
      - --policy-dir
      - /etc/dbox/policies
    environment:
      GRIMSEL_ADMIN_KEY: "${{GRIMSEL_ADMIN_KEY:?Set GRIMSEL_ADMIN_KEY in credentials.env}}"
      DBOX_DELEGATION_KEY: "${{DBOX_DELEGATION_KEY:?Set DBOX_DELEGATION_KEY in credentials.env}}"
      DBOX_CORS_ALLOW_ORIGINS: {cors_q}
      DBOX_AUDIT_RETENTION_DAYS: "${{DBOX_AUDIT_RETENTION_DAYS:-30}}"
      DBOX_HEARTBEAT_TTL_SECS: "${{DBOX_HEARTBEAT_TTL_SECS:-60}}"
      DBOX_POLICY_HISTORY_LIMIT: "${{DBOX_POLICY_HISTORY_LIMIT:-50}}"
    ports:
      - "127.0.0.1:{grimsel_port}:8080"
    volumes:
      - grimsel-data:/data
      - {registry_vol_q}
      - {policies_vol_q}
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:8080/v1/health"]
      interval: 5s
      timeout: 3s
      retries: 10
    networks:
      - grimsel-net
    restart: unless-stopped

  web:
    image: {web_img_q}
    networks:
      - grimsel-net
    restart: unless-stopped

  analyzer-service:
    image: {analyzer_img_q}
    env_file:
      - ../../credentials.env
    command:
      - --listen
      - 0.0.0.0:8081
      - --cvc5
      - /usr/local/bin/cvc5
      - --db-path
      - /data/analyzer-findings.redb
      - --grimsel-url
      - http://dbox-server:8080
      - --cors-allow-origins
      - {cors_q}
    environment:
      GRIMSEL_ADMIN_KEY: "${{GRIMSEL_ADMIN_KEY:?Set GRIMSEL_ADMIN_KEY in credentials.env}}"
      GRIMSEL_ANALYZER_API_TOKEN: "${{GRIMSEL_ANALYZER_API_TOKEN:?Set GRIMSEL_ANALYZER_API_TOKEN in credentials.env}}"
    ports:
      - "127.0.0.1:{analyzer_port}:8081"
    volumes:
      - analyzer-data:/data
    depends_on:
      dbox-server:
        condition: service_healthy
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:8081/v1/analyzer/health"]
      interval: 5s
      timeout: 3s
      retries: 10
    networks:
      - grimsel-net
    restart: unless-stopped

  gateway:
    image: {nginx_img_q}
    ports:
      - "127.0.0.1:{gateway_port}:8000"
    volumes:
      - {nginx_vol_q}
      - {ext_vol_q}
    depends_on:
      dbox-server:
        condition: service_healthy
      analyzer-service:
        condition: service_healthy
      web:
        condition: service_started
    networks:
      - grimsel-net
    restart: unless-stopped
"#,
        server_img_q = yaml_quote(&server_img),
        web_img_q = yaml_quote(&web_img),
        analyzer_img_q = yaml_quote(&analyzer_img),
        nginx_img_q = yaml_quote(&nginx_img),
        cors_q = yaml_quote(&cors),
        registry_vol_q = yaml_quote(&format!("{registry_host}:/etc/dbox/registry.toml:ro")),
        policies_vol_q = yaml_quote(&format!("{policies_host}:/etc/dbox/policies:ro")),
        nginx_vol_q = yaml_quote(&format!("{nginx_host}:/etc/nginx/conf.d/default.conf:ro")),
        ext_vol_q = yaml_quote(&format!(
            "{ext_serve_host}:/usr/share/nginx/grimsel-extensions:ro"
        )),
    )
}

/// Generates `~/.grimsel/stacks/grimsel/docker-compose.yml` for standalone Grimsel control plane.
pub fn render_grimsel_compose(params: &GrimselStackParams<'_>) -> String {
    let grimsel_services = render_grimsel_services(
        params.layout,
        params.manifest,
        params.local_images,
        params.grimsel_port,
        params.gateway_port,
        params.analyzer_port,
        None,
    );
    format!(
        "# Generated by grimsel ({ver}). Credentials loaded from ../../credentials.env (mode 0600).\nservices:\n{grimsel_services}\nvolumes:\n  grimsel-data:\n  analyzer-data:\n\nnetworks:\n  grimsel-net:\n    name: grimsel-net\n    driver: bridge\n",
        ver = params.manifest.version,
    )
}

/// Generates `~/.grimsel/stacks/openhands/docker-compose.yml` (or parallel/backend stack).
/// Never embeds literal credentials; uses `../../credentials.env` and persistent proxy `STATE_FILE`.
pub fn render_openhands_compose(params: &OpenHandsStackParams<'_>) -> String {
    let proxy_img = params
        .manifest
        .images
        .grimsel_docker_proxy
        .resolved(params.local_images);
    let openhands_app_img = params
        .manifest
        .images
        .openhands_app
        .resolved(params.local_images);
    let (box_repo, box_tag) = params
        .manifest
        .images
        .grimsel_box_openhands
        .repo_and_tag(params.local_images);
    let target_image = format!("{box_repo}:{box_tag}");

    let state_dir = params
        .openhands_state_dir
        .clone()
        .unwrap_or_else(|| params.layout.openhands_state_dir());
    let state_dir_str = state_dir.to_string_lossy().into_owned();

    let suffix = params.service_suffix.unwrap_or("");
    let proxy_self_name = if suffix.is_empty() {
        "grimsel-docker-proxy".to_string()
    } else {
        format!("grimsel-docker-proxy-{suffix}")
    };

    let grimsel_admin_url = "http://dbox-server:8080".to_string();
    let grimsel_agent_url = "http://dbox-server:8080".to_string();
    let oh_agent_env = format!(
        "{{\"GRIMSEL_URL\":\"{}\",\"GRIMSEL_GROUP_ID\":\"openhands\",\"HOME\":\"/tmp/grimsel-agent-home\"}}",
        grimsel_agent_url
    );

    let networks_block = if params.include_grimsel {
        "networks:\n  grimsel-net:\n    name: grimsel-net\n    driver: bridge\n"
    } else {
        "networks:\n  grimsel-net:\n    name: grimsel-net\n    external: true\n"
    };

    let proxy_depends = if params.include_grimsel {
        "    depends_on:\n      dbox-server:\n        condition: service_healthy\n"
    } else {
        ""
    };

    let app_depends = if params.include_grimsel {
        "    depends_on:\n      grimsel-docker-proxy:\n        condition: service_healthy\n      gateway:\n        condition: service_started\n"
    } else {
        "    depends_on:\n      grimsel-docker-proxy:\n        condition: service_healthy\n"
    };

    let grimsel_services = if params.include_grimsel {
        render_grimsel_services(
            params.layout,
            params.manifest,
            params.local_images,
            params.grimsel_port,
            params.gateway_port,
            params.analyzer_port,
            Some(params.openhands_port),
        )
    } else {
        String::new()
    };

    let grimsel_volumes = if params.include_grimsel {
        "  grimsel-data:\n  analyzer-data:\n"
    } else {
        ""
    };

    format!(
        r#"# Generated by grimsel ({ver}). Credentials loaded from ../../credentials.env (mode 0600).
services:
{grimsel_services}  grimsel-docker-proxy:
    image: {proxy_img_q}
    container_name: {proxy_self_name_q}
    env_file:
      - ../../credentials.env
    restart: unless-stopped
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
{proxy_depends}    environment:
      UPSTREAM_DOCKER_SOCK: "/var/run/docker.sock"
      LISTEN_DOCKER_SOCK: "/run/grimsel-docker-proxy/docker.sock"
      LISTEN_SOCK_MODE: "0666"
      STATE_FILE: "/var/lib/grimsel-docker-proxy/tokens.json"
      TARGET_IMAGES: {target_image_q}
      TARGET_LABEL_KEY: "sandbox_spec_id"
      TARGET_CONTAINER_PREFIX: "oh-agent-server-"
      ALLOWED_VOLUME_PREFIX: "openhands-workspace-"
      INJECT_SECURITY_OPT: "seccomp=unconfined,apparmor=unconfined"
      INJECT_UNCONFINED_SYSTEMPATHS: "true"
      INJECT_STATE_TMPFS: "/tmp/grimsel-box-state:rw,mode=1777,exec;/tmp/grimsel-agent-home:rw,mode=1777"
      SCOPED_CONTAINER_ACCESS: "true"
      SELF_CONTAINER_NAME: {proxy_self_name_q}
      ALLOW_KVM_DEVICE: "false"
      ALLOW_HOST_NETWORK: "false"
      GRIMSEL_ADMIN_URL: {grimsel_admin_url_q}
      GRIMSEL_ADMIN_KEY: "${{GRIMSEL_ADMIN_KEY:?Set GRIMSEL_ADMIN_KEY in credentials.env}}"
      GRIMSEL_ADMIN_TOKEN: "${{GRIMSEL_ADMIN_KEY:?Set GRIMSEL_ADMIN_KEY in credentials.env}}"
      GRIMSEL_AGENT_URL: {grimsel_agent_url_q}
      GRIMSEL_GROUP_ID: "openhands"
      GRIMSEL_TOKEN_TTL_SECS: "3600"
      GRIMSEL_TOKEN_AMBIENT: "true"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - grimsel-docker-proxy-sock:/run/grimsel-docker-proxy
      - grimsel-docker-proxy-state:/var/lib/grimsel-docker-proxy
    healthcheck:
      test: ["CMD", "/grimsel-docker-proxy", "-healthcheck"]
      interval: 5s
      timeout: 3s
      retries: 10
      start_period: 3s
    networks:
      - grimsel-net

  openhands-app:
    image: {openhands_app_img_q}
    restart: unless-stopped
{app_depends}    ports:
      - "127.0.0.1:{openhands_port}:3000"
    environment:
      DOCKER_HOST: "unix:///run/grimsel-docker-proxy/docker.sock"
      SANDBOX_USER_ID: "0"
      AGENT_SERVER_IMAGE_REPOSITORY: {box_repo_q}
      AGENT_SERVER_IMAGE_TAG: {box_tag_q}
      ENABLE_ACP: "true"
      LOG_ALL_EVENTS: "true"
      OH_AGENT_SERVER_ENV: {oh_agent_env_q}
      GRIMSEL_URL: {gateway_url_q}
    volumes:
      - grimsel-docker-proxy-sock:/run/grimsel-docker-proxy
      - {oh_state_vol_q}
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:3000/health"]
      interval: 10s
      timeout: 5s
      retries: 10
      start_period: 15s
    networks:
      - grimsel-net

volumes:
{grimsel_volumes}  grimsel-docker-proxy-sock:
  grimsel-docker-proxy-state:

{networks_block}"#,
        ver = params.manifest.version,
        proxy_img_q = yaml_quote(&proxy_img),
        target_image_q = yaml_quote(&target_image),
        proxy_self_name_q = yaml_quote(&proxy_self_name),
        grimsel_admin_url_q = yaml_quote(&grimsel_admin_url),
        grimsel_agent_url_q = yaml_quote(&grimsel_agent_url),
        openhands_app_img_q = yaml_quote(&openhands_app_img),
        openhands_port = params.openhands_port,
        box_repo_q = yaml_quote(&box_repo),
        box_tag_q = yaml_quote(&box_tag),
        oh_agent_env_q = yaml_quote(&oh_agent_env),
        gateway_url_q = yaml_quote(&format!("http://127.0.0.1:{}", params.gateway_port)),
        oh_state_vol_q = yaml_quote(&format!("{state_dir_str}:/.openhands")),
    )
}
