mod helm;

use crate::{
    backend::{markdown_text, source_files},
    output::write_file,
};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use regex::Regex;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    time::Duration,
};
use tokio::process::Command;

pub use helm::helm_binary;

#[derive(Args)]
pub struct Options {
    #[arg(
        long,
        required_unless_present_any = ["from_dir", "chart"],
        conflicts_with_all = ["from_dir", "chart", "values", "set", "release_name"]
    )]
    context: Option<String>,
    #[arg(long, conflicts_with = "from_dir")]
    namespace: Option<String>,
    #[arg(long, conflicts_with_all = ["values", "set", "release_name"])]
    from_dir: Option<PathBuf>,
    #[arg(long, conflicts_with = "from_dir")]
    chart: Option<PathBuf>,
    #[arg(short = 'f', long, requires = "chart")]
    values: Vec<PathBuf>,
    #[arg(long, requires = "chart")]
    set: Vec<String>,
    #[arg(long, requires = "chart", default_value = "poke-recon")]
    release_name: String,
    #[arg(long)]
    out: PathBuf,
    #[command(flatten)]
    ci: crate::adoption::CiOptions,
}

// Read only fields used by the report. Kubernetes data/stringData and all
// annotations are unknown fields and discarded by serde during deserialization.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Manifest {
    kind: String,
    metadata: Metadata,
    spec: Spec,
    status: Status,
    items: Vec<Manifest>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Metadata {
    name: String,
    namespace: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Spec {
    ingress_class_name: Option<String>,
    controller: Option<String>,
    tls: Option<Tls>,
    routes: Vec<TraefikRoute>,
    egress: Vec<Egress>,
    secret_store_ref: Option<Store>,
    target: Option<Metadata>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Tls {
    Ingress(Vec<IngressTls>),
    Traefik(TraefikTls),
}

#[derive(Deserialize)]
struct IngressTls {
    #[serde(default)]
    hosts: Vec<String>,
}

#[derive(Deserialize)]
struct TraefikTls {
    #[serde(rename = "domains", default)]
    domains: Vec<TlsDomain>,
}

#[derive(Deserialize)]
struct TlsDomain {
    #[serde(default)]
    main: String,
    #[serde(default)]
    sans: Vec<String>,
}

#[derive(Deserialize)]
struct TraefikRoute {
    #[serde(rename = "match", default)]
    predicate: String,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Status {
    load_balancer: LoadBalancer,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct LoadBalancer {
    ingress: Option<Vec<LoadBalancerIngress>>,
}

#[derive(Deserialize)]
struct LoadBalancerIngress {
    ip: Option<String>,
    hostname: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Store {
    name: String,
    #[serde(default = "store_kind")]
    kind: String,
}

fn store_kind() -> String {
    "SecretStore".into()
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Egress {
    ports: Vec<Port>,
    to: Vec<Peer>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PortNumber {
    Number(u16),
    Name(String),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Port {
    protocol: Option<String>,
    port: Option<PortNumber>,
    end_port: Option<u16>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Peer {
    ip_block: Option<IpBlock>,
    namespace_selector: Option<IgnoredAny>,
    pod_selector: Option<IgnoredAny>,
}

#[derive(Deserialize, Serialize)]
struct IpBlock {
    cidr: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    except: Vec<String>,
}

#[derive(Default, Serialize)]
struct IngressSummary {
    count: usize,
    classes_used: BTreeMap<String, usize>,
    tls_hosts_count: usize,
    empty_loadbalancer_ingresses: Vec<EmptyIngress>,
}

#[derive(Serialize)]
struct EmptyIngress {
    name: String,
    ingress_class_name: Option<String>,
}

#[derive(Default, Serialize)]
struct TraefikSummary {
    count: usize,
    tls_count: usize,
    hosts: BTreeSet<String>,
    tls_hosts: BTreeSet<String>,
}

#[derive(Default, Serialize)]
struct NamespacePolicies {
    count: usize,
    egress_rule_count: usize,
    egress_ports: BTreeSet<String>,
    egress_peers: BTreeSet<String>,
    ip_blocks: Vec<IpBlock>,
}

#[derive(Serialize)]
struct ExternalSecret {
    name: String,
    secret_store_ref: Option<Store>,
    target_secret_name: String,
}

#[derive(Serialize)]
struct Snapshot {
    crds: BTreeMap<&'static str, Value>,
    ingress_summary: IngressSummary,
    ingress_classes: BTreeMap<String, Option<String>>,
    traefik_ingressroutes: TraefikSummary,
    network_policies: BTreeMap<String, NamespacePolicies>,
    external_secrets: Vec<ExternalSecret>,
    services: usize,
    deployments: usize,
    secret_manifests: usize,
    #[serde(skip)]
    tls_hosts: BTreeSet<String>,
}

impl Snapshot {
    fn new() -> Self {
        Self {
            crds: ["Ingress", "IngressRoute", "Gateway", "ExternalSecret"]
                .into_iter()
                .map(|kind| (kind, json!({"installed": false})))
                .collect(),
            ingress_summary: IngressSummary::default(),
            ingress_classes: BTreeMap::new(),
            traefik_ingressroutes: TraefikSummary::default(),
            network_policies: BTreeMap::new(),
            external_secrets: Vec::new(),
            services: 0,
            deployments: 0,
            secret_manifests: 0,
            tls_hosts: BTreeSet::new(),
        }
    }

    fn observe(&mut self, kind: &str) {
        if let Some(value) = self.crds.get_mut(kind) {
            *value = json!({"installed": true});
        }
    }

    fn add(&mut self, manifest: Manifest) {
        let kind = manifest.kind.as_str();
        self.observe(kind.strip_suffix("List").unwrap_or(kind));
        for item in manifest.items {
            self.add(item);
        }
        let name = manifest.metadata.name;
        let ns = manifest.metadata.namespace.as_deref().unwrap_or("default");
        let object = format!("{ns}/{name}");
        let spec = manifest.spec;
        match kind {
            "Ingress" => {
                let info = &mut self.ingress_summary;
                info.count += 1;
                *info
                    .classes_used
                    .entry(
                        spec.ingress_class_name
                            .clone()
                            .unwrap_or_else(|| "(unset)".into()),
                    )
                    .or_default() += 1;
                if let Some(Tls::Ingress(tls)) = spec.tls {
                    self.tls_hosts
                        .extend(tls.into_iter().flat_map(|tls| tls.hosts));
                    info.tls_hosts_count = self.tls_hosts.len();
                }
                let has_address =
                    manifest
                        .status
                        .load_balancer
                        .ingress
                        .iter()
                        .flatten()
                        .any(|entry| {
                            [entry.ip.as_deref(), entry.hostname.as_deref()]
                                .into_iter()
                                .flatten()
                                .any(|value| !value.trim().is_empty())
                        });
                if !has_address {
                    info.empty_loadbalancer_ingresses.push(EmptyIngress {
                        name: object,
                        ingress_class_name: spec.ingress_class_name,
                    });
                }
            }
            "IngressClass" => {
                self.ingress_classes.insert(name, spec.controller);
            }
            "IngressRoute" => {
                let info = &mut self.traefik_ingressroutes;
                info.count += 1;
                let hosts = traefik_hosts(&spec.routes);
                info.hosts.extend(hosts.iter().cloned());
                if let Some(Tls::Traefik(tls)) = spec.tls {
                    info.tls_count += 1;
                    info.tls_hosts.extend(hosts);
                    for domain in tls.domains {
                        if !domain.main.is_empty() {
                            info.tls_hosts.insert(domain.main);
                        }
                        info.tls_hosts.extend(domain.sans);
                    }
                }
            }
            "NetworkPolicy" => {
                let info = self.network_policies.entry(ns.into()).or_default();
                info.count += 1;
                for rule in spec.egress {
                    info.egress_rule_count += 1;
                    if rule.ports.is_empty() {
                        info.egress_ports.insert("all".into());
                    }
                    if rule.to.is_empty() {
                        info.egress_peers.insert("all".into());
                    }
                    for port in rule.ports {
                        let protocol = port.protocol.as_deref().unwrap_or("TCP");
                        let start = match port.port {
                            Some(PortNumber::Number(n)) => n.to_string(),
                            Some(PortNumber::Name(name)) => name,
                            None => "*".into(),
                        };
                        let range = port
                            .end_port
                            .map_or(start.clone(), |end| format!("{start}-{end}"));
                        info.egress_ports.insert(format!("{protocol}/{range}"));
                    }
                    for peer in rule.to {
                        let kind = match (peer.ip_block, peer.namespace_selector, peer.pod_selector)
                        {
                            (Some(block), _, _) => {
                                info.ip_blocks.push(block);
                                "ipBlock"
                            }
                            (_, Some(_), Some(_)) => "namespaceSelector + podSelector",
                            (_, Some(_), _) => "namespaceSelector",
                            (_, _, Some(_)) => "podSelector",
                            _ => "all",
                        };
                        info.egress_peers.insert(kind.into());
                    }
                }
            }
            "ExternalSecret" => self.external_secrets.push(ExternalSecret {
                name: object,
                secret_store_ref: spec.secret_store_ref,
                target_secret_name: spec
                    .target
                    .map(|target| target.name)
                    .filter(|name| !name.is_empty())
                    .unwrap_or(name),
            }),
            "Service" => self.services += 1,
            "Deployment" => self.deployments += 1,
            "Secret" => self.secret_manifests += 1,
            _ => {}
        }
    }

    fn report(mut self) -> Value {
        self.ingress_summary
            .empty_loadbalancer_ingresses
            .sort_by(|a, b| a.name.cmp(&b.name));
        self.external_secrets.sort_by(|a, b| a.name.cmp(&b.name));
        json!({
            "summary": {"errors": 0, "warnings": self.ingress_summary.empty_loadbalancer_ingresses.len()},
            "findings": self.ingress_summary.empty_loadbalancer_ingresses.iter().map(|ingress| json!({
                "rule": "recon_empty_loadbalancer_ingress", "severity": "warning",
                "ingress": ingress, "detail": "Check IngressClass → Service ClusterIP discovery",
            })).collect::<Vec<_>>(),
            "crds": self.crds,
            "ingress_summary": self.ingress_summary,
            "ingress_classes": self.ingress_classes,
            "traefik_ingressroutes": self.traefik_ingressroutes,
            "network_policies": {"count": self.network_policies.values().map(|info| info.count).sum::<usize>(),
                "by_namespace": self.network_policies},
            "external_secrets": {"count": self.external_secrets.len(), "items": self.external_secrets},
            "services": self.services,
            "deployments": self.deployments,
            "secret_manifests": self.secret_manifests,
        })
    }
}

fn traefik_hosts(routes: &[TraefikRoute]) -> BTreeSet<String> {
    let calls = Regex::new(r#"\bHost(?:SNI)?\(([^\)]*)\)"#).unwrap();
    let args = Regex::new(r#"[\x60"']([A-Za-z0-9._*-]+)[\x60"']"#).unwrap();
    routes
        .iter()
        .flat_map(|route| calls.captures_iter(&route.predicate))
        .flat_map(|call| args.captures_iter(call.get(1).unwrap().as_str()))
        .map(|arg| arg[1].to_owned())
        .collect()
}

fn ingest(snapshot: &mut Snapshot, input: &[u8]) -> Result<()> {
    for doc in yaml_serde::Deserializer::from_slice(input) {
        let manifest = Option::<Manifest>::deserialize(doc)
            .map_err(|_| anyhow::anyhow!("invalid Kubernetes manifest"))?;
        if let Some(manifest) = manifest {
            snapshot.add(manifest);
        }
    }
    Ok(())
}

const RESOURCES: &[(&str, &str, bool, bool)] = &[
    ("ingresses.networking.k8s.io", "Ingress", true, false),
    (
        "ingressclasses.networking.k8s.io",
        "IngressClass",
        false,
        false,
    ),
    ("services", "Service", true, false),
    (
        "networkpolicies.networking.k8s.io",
        "NetworkPolicy",
        true,
        false,
    ),
    ("deployments.apps", "Deployment", true, false),
    ("ingressroutes.traefik.io", "IngressRoute", true, true),
    ("gateways.gateway.networking.k8s.io", "Gateway", true, true),
    (
        "externalsecrets.external-secrets.io",
        "ExternalSecret",
        true,
        true,
    ),
];

async fn acquire(snapshot: &mut Snapshot, context: &str, namespace: Option<&str>) -> Result<()> {
    for (resource, kind, namespaced, optional) in RESOURCES.iter().copied() {
        let mut cmd = Command::new("kubectl");
        cmd.kill_on_drop(true)
            .arg(format!("--context={context}"))
            .args(["--request-timeout=15s", "get", resource, "-o", "json"]);
        if namespaced {
            if let Some(ns) = namespace {
                cmd.arg(format!("--namespace={ns}"));
            } else {
                cmd.arg("-A");
            }
        }
        let output = tokio::time::timeout(Duration::from_secs(30), cmd.output())
            .await
            .map_err(|_| anyhow::anyhow!("kubectl timed out for {resource}"))?
            .map_err(|_| anyhow::anyhow!("could not execute kubectl"))?;
        if !output.status.success() {
            let resource_type_missing = format!(
                "the server doesn't have a resource type \"{}\"",
                resource.split('.').next().unwrap()
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            if optional
                && stderr.lines().any(|line| {
                    line.trim().strip_prefix("error: ").unwrap_or(line.trim())
                        == resource_type_missing
                        || line.trim().strip_prefix("error: ").unwrap_or(line.trim())
                            == format!("the server doesn't have a resource type \"{resource}\"")
                })
            {
                continue;
            }
            bail!("kubectl could not list {resource}");
        }
        snapshot.observe(kind);
        ingest(snapshot, &output.stdout)?;
    }
    Ok(())
}

fn md(report: &Value) -> String {
    let ingress = &report["ingress_summary"];
    let traefik = &report["traefik_ingressroutes"];
    let policies = &report["network_policies"];
    let secrets = &report["external_secrets"];
    let show = |value: &Value| markdown_text(value.as_str().unwrap_or("(unset)"));
    let list = |value: &Value| {
        value
            .as_array()
            .into_iter()
            .flatten()
            .map(show)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut md = format!(
        "# Kubernetes recon\n\nIngresses: {} · TLS hosts: {} · Services: {} · Deployments: {}\n",
        ingress["count"], ingress["tls_hosts_count"], report["services"], report["deployments"]
    );
    if report["source"] == "helm-chart" {
        md.push_str(&format!(
            "\nSource: helm-chart\nChart: {}\nRelease: {}\nValues files: {}\n",
            show(&report["chart"]),
            show(&report["release_name"]),
            list(&report["values"]),
        ));
    }
    md.push_str("\n## Resource kinds\n\n");
    for (kind, status) in report["crds"].as_object().unwrap() {
        md.push_str(&format!(
            "- {kind}: {}\n",
            if status["installed"] == true {
                "present"
            } else {
                "absent from snapshot"
            }
        ));
    }
    md.push_str("\n## Ingress classes\n\n");
    for (class, count) in ingress["classes_used"].as_object().unwrap() {
        md.push_str(&format!(
            "- {}: {count} ingress(es), controller {}\n",
            markdown_text(class),
            show(&report["ingress_classes"][class])
        ));
    }
    md.push_str("\n## Ingresses with empty load balancer status\n\nCheck IngressClass → Service ClusterIP discovery.\n\n");
    for entry in ingress["empty_loadbalancer_ingresses"].as_array().unwrap() {
        md.push_str(&format!(
            "- {} · class {}\n",
            show(&entry["name"]),
            show(&entry["ingress_class_name"])
        ));
    }
    md.push_str(&format!(
        "\n## Traefik IngressRoutes\n\n{} routes · {} with TLS\n\nHosts: {}\n\nTLS hosts: {}\n",
        traefik["count"],
        traefik["tls_count"],
        list(&traefik["hosts"]),
        list(&traefik["tls_hosts"])
    ));
    md.push_str(&format!(
        "\n## Network policies\n\n{} policies\n\n",
        policies["count"]
    ));
    for (ns, info) in policies["by_namespace"].as_object().unwrap() {
        let cidrs = info["ip_blocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| show(&value["cidr"]))
            .collect::<Vec<_>>()
            .join(", ");
        md.push_str(&format!(
            "- {} · {} policies · {} egress rules · ports: {} · peers: {} · CIDRs: {}\n",
            markdown_text(ns),
            info["count"],
            info["egress_rule_count"],
            list(&info["egress_ports"]),
            list(&info["egress_peers"]),
            cidrs
        ));
    }
    md.push_str(&format!(
        "\n## External secrets\n\n{} resources · {} Secret manifests skipped\n\n",
        secrets["count"], report["secret_manifests"]
    ));
    for item in secrets["items"].as_array().unwrap() {
        md.push_str(&format!(
            "- {} · {} {} → {}\n",
            show(&item["name"]),
            show(&item["secret_store_ref"]["kind"]),
            show(&item["secret_store_ref"]["name"]),
            show(&item["target_secret_name"])
        ));
    }
    md
}

pub async fn run(opts: Options) -> Result<u8> {
    let mut snapshot = Snapshot::new();
    let chart_redactions = if let Some(chart) = &opts.chart {
        let rendered = helm::render(chart, &opts).await?;
        ingest(&mut snapshot, &rendered)?;
        Some(helm::set_redactions(&opts.set))
    } else {
        None
    };
    if let Some(path) = &opts.from_dir {
        ensure!(path.is_dir(), "recon --from-dir requires a directory");
        let templates = path.join("templates");
        let chart = path.join("Chart.yaml").is_file();
        let chart_hint =
            "directory contains unrendered Helm templates. Use poke recon --chart <dir>";
        let files = source_files(path)?;
        if chart {
            for file in files.iter().filter(|file| file.starts_with(&templates)) {
                let input = fs::read(file).context("cannot read Helm template")?;
                ensure!(!input.windows(2).any(|w| w == b"{{"), "{chart_hint}");
            }
        }
        for file in files {
            if matches!(
                file.extension().and_then(|ext| ext.to_str()),
                Some("yaml" | "yml" | "json")
            ) {
                let input = fs::read(file).context("cannot read Kubernetes manifest")?;
                ingest(&mut snapshot, &input).with_context(|| {
                    if chart && input.windows(2).any(|w| w == b"{{") {
                        chart_hint
                    } else {
                        "could not load Kubernetes manifests"
                    }
                })?;
            }
        }
    } else if let Some(context) = opts.context {
        ensure!(
            !context.is_empty() && opts.namespace.as_deref().is_none_or(|ns| !ns.is_empty()),
            "recon requires a nonempty context and namespace"
        );
        acquire(&mut snapshot, &context, opts.namespace.as_deref()).await?;
    }
    let mut report = snapshot.report();
    if let Some(redactions) = chart_redactions {
        report["chart"] = json!(opts.chart.as_ref().map(|path| path.to_string_lossy()));
        report["release_name"] = json!(opts.release_name);
        report["values"] = json!(
            opts.values
                .iter()
                .map(|path| path.to_string_lossy())
                .collect::<Vec<_>>()
        );
        helm::redact_report(&mut report, &redactions);
        report["source"] = json!("helm-chart");
    }
    write_file(
        &opts.out.join("recon.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    write_file(&opts.out.join("RECON.md"), md(&report))?;
    opts.ci
        .emit(&report["findings"], None, &Default::default())?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn list_with_secret_skips_payload_and_metadata() {
        let mut snapshot = Snapshot::new();
        ingest(
            &mut snapshot,
            br#"{"kind":"List","items":[
            {"kind":"Secret","metadata":{"name":"secret-canary"},
             "data":{"canary":"base64-canary"},"stringData":{"xyz":"canary-value"}},
            {"kind":"Ingress","metadata":{"name":"edge"},"spec":{"tls":[{"hosts":["edge.local"]}]}}
        ]}"#,
        )
        .unwrap();
        let report = snapshot.report();
        assert_eq!(report["secret_manifests"], 1);
        assert_eq!(report["ingress_summary"]["tls_hosts_count"], 1);
        assert!(!report.to_string().contains("canary"));
        assert!(!md(&report).contains("canary"));
    }
}
