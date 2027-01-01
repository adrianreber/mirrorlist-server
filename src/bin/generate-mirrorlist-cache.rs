#![deny(warnings)]
#[macro_use]
extern crate diesel;
extern crate chrono;
extern crate dns_lookup;
extern crate dotenv;
extern crate indicatif;

pub mod common;
pub mod db;

use chrono::{DateTime, Utc};
use common::functions::{
    find_in_file_details_cache_directory_cache, find_in_file_details_cache_files_cache,
    find_in_int_repeated_int_map, find_in_int_repeated_string_map, find_in_string_repeated_int_map,
};
use common::protos::mirrormanager::{
    FileDetailsCacheDirectoryType, FileDetailsCacheFilesType, FileDetailsType, IntIntMap,
    IntRepeatedIntMap, IntRepeatedStringMap, IntStringMap, MirrorList, MirrorListCacheType,
    StringBoolMap, StringRepeatedIntMap, StringStringMap,
};
use console::style;
use diesel::pg::PgConnection;
use diesel::prelude::*;
use dns_lookup::lookup_host;
use getopts::Options;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ipnetwork::IpNetwork;
use protobuf::{CodedOutputStream, Message};
use std::collections::HashMap;
use std::convert::TryInto;
use std::env;
use std::fs::File;
use std::net::IpAddr;
use std::process;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};

/* This implementation ignores 'directory_exclusive_host' as it has never been used
 * and it cannot be set from MirrorManager2.
 *
 * 'location' is also ignored as MirrorManager2 did never support that.
 *
 * 'ordered_mirrorlist' is also ignored as the Rust based mirrorlist-server does not evaluate it.
 * */

const STEPS: i32 = 18;
static CALL_COUNT: AtomicUsize = AtomicUsize::new(1);
static DEBUG: AtomicUsize = AtomicUsize::new(0);

fn pg_conn(conf: String) -> PgConnection {
    dotenv::from_filename(&conf).ok();

    let db_url = match env::var("DB_URL") {
        Ok(d) => d,
        _ => {
            println!("Error reading configuration file {conf}");
            process::exit(1);
        }
    };
    PgConnection::establish(&db_url).expect("Error connecting to database")
}

fn print_step(msg: String) {
    let d = DEBUG.load(Ordering::SeqCst);
    let s = CALL_COUNT.load(Ordering::SeqCst);
    CALL_COUNT.fetch_add(1, Ordering::SeqCst);
    if d == 0 {
        return;
    }
    println!(
        " Step {}: {}",
        style(format!("[{s}/{STEPS}]")).bold().dim(),
        msg
    );
}

fn get_netblocks(c: &mut PgConnection) -> Vec<(i32, String)> {
    use db::schema::host_netblock::dsl::*;
    let query = host_netblock.select((host_id, netblock));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(i32, String)>(c)
        .expect("Error loading host ids")
}

fn get_host_country_allowed(c: &mut PgConnection) -> Vec<(i32, String)> {
    use db::schema::host_country_allowed::dsl::*;
    let query = host_country_allowed.select((host_id, country));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(i32, String)>(c)
        .expect("Error loading host ids")
}

fn get_directories(c: &mut PgConnection) -> Vec<db::models::Directory> {
    use db::schema::directory::dsl::*;
    let query = directory.select((id, name));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<db::models::Directory>(c)
        .expect("Error loading directories")
}

/// Get the name and the directory ID of all directory aliases.
///
/// scan-primary-mirror records a symbolic link which points to a directory
/// as a directory alias. A MirrorManager database which has not been
/// migrated yet does not have the table `directory_alias`. This returns no
/// aliases for such a database.
fn get_directory_aliases(c: &mut PgConnection) -> Vec<(String, i32)> {
    let exists = diesel::select(diesel::dsl::sql::<diesel::sql_types::Bool>(
        "to_regclass('directory_alias') IS NOT NULL",
    ));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&exists);
    print_step(debug.to_string());
    if !exists
        .get_result::<bool>(c)
        .expect("Error checking for table directory_alias")
    {
        return Vec::new();
    }

    use db::schema::directory_alias::dsl::*;
    let query = directory_alias.select((name, directory_id)).order(name);
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(String, i32)>(c)
        .expect("Error loading directory aliases")
}

type Repository = (
    Option<String>,
    Option<i32>,
    Option<i32>,
    Option<i32>,
    Option<i32>,
    bool,
);

fn get_repositories(c: &mut PgConnection) -> Vec<Repository> {
    use db::schema::repository::dsl::*;
    let query = repository
        .select((
            prefix,
            category_id,
            version_id,
            arch_id,
            directory_id,
            disabled,
        ))
        .filter(directory_id.is_not_null())
        .filter(version_id.is_not_null())
        .filter(arch_id.is_not_null());
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<Repository>(c)
        .expect("Error loading repositories")
}

type FileDetail = (
    i32,
    String,
    Option<i64>,
    Option<i64>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn get_file_details(c: &mut PgConnection) -> Vec<FileDetail> {
    use db::schema::file_detail::dsl::*;
    let query = file_detail
        .select((
            directory_id,
            filename,
            timestamp,
            size,
            sha1,
            md5,
            sha256,
            sha512,
        ))
        .order(timestamp.desc());
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<FileDetail>(c)
        .expect("Error loading file details")
}

fn get_host_categories(c: &mut PgConnection) -> Vec<(i32, Option<i32>, Option<i32>, bool)> {
    use db::schema::host_category::dsl::*;
    let query = host_category.select((id, host_id, category_id, always_up2date));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(i32, Option<i32>, Option<i32>, bool)>(c)
        .expect("Error loading host categories")
}

fn get_arches(c: &mut PgConnection) -> Vec<(i32, String)> {
    use db::schema::arch::dsl::*;
    let query = arch.select((id, name));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(i32, String)>(c)
        .expect("Error loading arches")
}

fn get_category_directories(c: &mut PgConnection) -> Vec<(i32, i32)> {
    use db::schema::category_directory::dsl::*;
    let query = category_directory.select((category_id, directory_id));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(i32, i32)>(c)
        .expect("Error loading category directories")
}

fn get_categories(c: &mut PgConnection) -> Vec<(i32, i32)> {
    use db::schema::category::dsl::*;
    let query = category.select((id, topdir_id));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(i32, i32)>(c)
        .expect("Error loading categories")
}

fn get_netblock_countries(c: &mut PgConnection) -> Vec<(String, String)> {
    use db::schema::netblock_country::dsl::*;
    let query = netblock_country.select((netblock, country));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(String, String)>(c)
        .expect("Error loading country continent redirects")
}

fn get_country_continent_redirects(c: &mut PgConnection) -> Vec<(String, String)> {
    use db::schema::country_continent_redirect::dsl::*;
    let query = country_continent_redirect.select((country, continent));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(String, String)>(c)
        .expect("Error loading country continent redirects")
}

fn get_repository_redirects(c: &mut PgConnection) -> Vec<(String, Option<String>)> {
    use db::schema::repository_redirect::dsl::*;
    let query = repository_redirect.select((from_repo, to_repo));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(String, Option<String>)>(c)
        .expect("Error loading repository redirects")
}

fn get_host_category_urls(c: &mut PgConnection) -> Vec<(i32, i32, String)> {
    use db::schema::host_category_url::dsl::*;
    let query = host_category_url
        .select((id, host_category_id, url))
        .filter(private.eq(false));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(i32, i32, String)>(c)
        .expect("Error loading host category urls")
}

fn get_host_category_dirs(c: &mut PgConnection) -> Vec<(i32, i32)> {
    use db::schema::host_category_dir::dsl::*;
    let query = host_category_dir
        .select((host_category_id, directory_id))
        .filter(up2date.eq(true));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query
        .load::<(i32, i32)>(c)
        .expect("Error loading host category dirs")
}

fn get_element(host: i32, element: &[(i32, String)]) -> Vec<String> {
    let mut n: Vec<String> = Vec::new();
    for e in element {
        if e.0 == host {
            n.push(String::from(&e.1));
        }
    }
    n
}

fn get_host(host: i32, hosts: &[Host]) -> Host {
    for h in hosts {
        if h.0 == host {
            return h.clone();
        }
    }
    let mut host = hosts[0].clone();
    host.0 = -1;
    host
}

/* id, site.user_active, user_active, admin_active, bandwidth, country, asn_clients,
 * asn (can be NULL), max_connections, site.admin_active, private, site.private, internet2,
 * internet2_clients, name */
type Host = (
    i32,
    bool,
    bool,
    bool,
    i32,
    Option<String>,
    bool,
    Option<i32>,
    i32,
    bool,
    bool,
    bool,
    bool,
    bool,
    String,
);

fn get_hosts(c: &mut PgConnection) -> Vec<Host> {
    use db::schema::host::dsl::*;
    use db::schema::site::dsl::*;

    let query = host.inner_join(site).select((
        db::schema::host::dsl::id,          /* 0 */
        db::schema::site::dsl::user_active, /* 1 */
        db::schema::host::dsl::user_active,
        db::schema::host::dsl::admin_active,
        db::schema::host::dsl::bandwidth_int,
        db::schema::host::dsl::country, /* 5 */
        db::schema::host::dsl::asn_clients,
        db::schema::host::dsl::asn,
        db::schema::host::dsl::max_connections,
        db::schema::site::dsl::admin_active,
        db::schema::host::dsl::private, /* 10 */
        db::schema::site::dsl::private,
        db::schema::host::dsl::internet2,
        db::schema::host::dsl::internet2_clients, /* 13 */
        db::schema::host::dsl::name,              /* 14 */
    ));
    let debug = diesel::debug_query::<diesel::pg::Pg, _>(&query);
    print_step(debug.to_string());
    query.load::<Host>(c).expect("Error loading host ids")
}

fn is_host_active(h: Host) -> bool {
    /* site.user_active, user_active, admin_active, site.admin_active
     * The python implementation did not check site.admin_active. */
    h.1 && h.2 && h.3 && h.9
}

fn is_host_private(h: &Host) -> bool {
    h.10 || h.11
}

fn parse_ip(input: String, host: String) -> Result<Vec<IpNet>, String> {
    /* This function is unnecessarily complicated as it has
     * to deal with the free form input from users. */
    let ip_string = String::from(input.trim());
    let net = match IpNet::from_str(&ip_string) {
        Ok(net) => net,
        _ => {
            let ip = match IpAddr::from_str(&ip_string) {
                Ok(ip) => ip,
                _ => {
                    /* If IpAddr was not able to parse it, it is either
                     * an IP address with a netmask 1.2.3.4/255.255.255.248
                     * or a DNS name. If it can be split at '/' it is an IP
                     * with a netmask, else try to resolve it. */
                    let split_ip: Vec<&str> = ip_string.split('/').collect();
                    if split_ip.len() != 2 {
                        /* Probably DNS name */
                        let ips = lookup_host(&ip_string);
                        if ips.is_err() {
                            if DEBUG.load(Ordering::SeqCst) == 1 {
                                println!("DNS resolve error {ip_string} for host {host}\n");
                            }
                            return Err("Parse Error".to_string());
                        }
                        let mut result: Vec<IpNet> = Vec::new();
                        for ip in ips.unwrap() {
                            let n: IpNet = match ip {
                                IpAddr::V4(ip4) => IpNet::V4(Ipv4Net::from(ip4)),
                                IpAddr::V6(ip6) => IpNet::V6(Ipv6Net::from(ip6)),
                            };
                            result.push(n);
                        }

                        return Ok(result);
                    }
                    let prefix: Result<std::net::IpAddr, std::net::AddrParseError> =
                        IpAddr::from_str(split_ip[0]);
                    let suffix: Result<std::net::IpAddr, std::net::AddrParseError> =
                        IpAddr::from_str(split_ip[1]);
                    if prefix.is_err() && suffix.is_err() {
                        return Err("Parse Error".to_string());
                    }
                    /* There is already IpNet imported but it seems only IpNetwork
                     * can parse x.x.x.x/x.x.x.x */
                    let ip_network = IpNetwork::with_netmask(prefix.unwrap(), suffix.unwrap());
                    if ip_network.is_err() {
                        /* Parsing failed. Ignore it. */
                        return Err("Parse Error".to_string());
                    }
                    let mut with_mask = ip_network.clone().unwrap().ip().to_string();
                    with_mask.push('/');
                    let netmask = ip_network.unwrap().prefix().to_string();
                    with_mask.push_str(&netmask);
                    let n = IpNet::from_str(&with_mask);
                    if n.is_err() {
                        /* Parsing failed. Ignore it. */
                        return Err("Parse Error".to_string());
                    }
                    return Ok(vec![n.unwrap()]);
                }
            };
            let mut with_mask = String::from(&ip_string);
            if ip.is_ipv4() {
                with_mask.push_str("/32");
            } else {
                with_mask.push_str("/128");
            }
            IpNet::from_str(&with_mask).unwrap()
        }
    };
    Ok(vec![net])
}

/* HostBandwidthCache */
fn get_hbc(hosts: &[Host]) -> Vec<IntIntMap> {
    let mut hbc: Vec<IntIntMap> = Vec::new();

    for h in hosts {
        let mut hb = IntIntMap::new();
        /* Allow a maximum of 10Gbit/s. */
        let i = h.4.clamp(1, 10000);
        hb.set_key(h.0.into());
        hb.set_value(i.into());
        hbc.push(hb);
    }

    hbc
}

/* HostMaxConnectionCache */
fn get_hmcc(hosts: &[Host]) -> Vec<IntIntMap> {
    let mut hmcc: Vec<IntIntMap> = Vec::new();

    for h in hosts {
        let mut hmc = IntIntMap::new();
        hmc.set_key(h.0.into());
        hmc.set_value(h.8.into());
        hmcc.push(hmc);
    }

    hmcc
}

/* HostCountryCache */
fn get_hcc(hosts: &[Host]) -> Vec<IntStringMap> {
    let mut hcc: Vec<IntStringMap> = Vec::new();

    for h in hosts {
        let mut hc = IntStringMap::new();
        if h.5.is_none() {
            continue;
        }
        hc.set_key(h.0.into());
        hc.set_value(h.5.as_ref().unwrap().to_uppercase());
        hcc.push(hc);
    }

    hcc
}

/* HostAsnCache */
fn get_hac(hosts: &[Host]) -> Vec<IntRepeatedIntMap> {
    let mut hac: Vec<IntRepeatedIntMap> = Vec::new();

    for h in hosts {
        if !h.6 {
            continue;
        }
        if h.7.is_none() {
            continue;
        }
        let i = find_in_int_repeated_int_map(&hac, h.7.unwrap().into());
        if i != -1 {
            let val = &mut hac[i as usize].value;
            val.push(h.0.into());
        } else {
            let mut hc = IntRepeatedIntMap::new();
            hc.set_key(h.7.unwrap().into());
            hc.value.push(h.0.into());
            hac.push(hc);
        }
    }

    hac
}

/* MirrorAsnCache: ASN of each active mirror itself, whether or not its
 * administrator opted into serving clients from the same ASN. */
fn get_mac(hosts: &[Host]) -> Vec<IntRepeatedIntMap> {
    let mut mac: Vec<IntRepeatedIntMap> = Vec::new();

    for h in hosts {
        if !is_host_active(h.clone()) {
            continue;
        }
        let Some(asn) = h.7 else {
            continue;
        };
        let i = find_in_int_repeated_int_map(&mac, asn.into());
        if i != -1 {
            mac[i as usize].value.push(h.0.into());
        } else {
            let mut hc = IntRepeatedIntMap::new();
            hc.set_key(asn.into());
            hc.value.push(h.0.into());
            mac.push(hc);
        }
    }

    mac
}

/* MirrorAddressCache: addresses of each active mirror itself, resolved from
 * the mirror's host name. */
fn get_madc(hosts: &[Host]) -> Vec<StringRepeatedIntMap> {
    let mut madc: Vec<StringRepeatedIntMap> = Vec::new();

    for h in hosts {
        if !is_host_active(h.clone()) {
            continue;
        }
        let Ok(nets) = parse_ip(h.14.clone(), h.14.clone()) else {
            continue;
        };
        for net in nets {
            let key = net.to_string();
            let i = find_in_string_repeated_int_map(&madc, &key);
            if i != -1 {
                madc[i as usize].value.push(h.0.into());
            } else {
                let mut entry = StringRepeatedIntMap::new();
                entry.set_key(key);
                entry.value.push(h.0.into());
                madc.push(entry);
            }
        }
    }

    madc
}

/* HostCountryAllowedCache */
fn get_hcac(c: &mut PgConnection, hosts: &[Host]) -> Vec<IntRepeatedStringMap> {
    let mut hcac: Vec<IntRepeatedStringMap> = Vec::new();

    let hcac_raw = get_host_country_allowed(c);

    for h in hosts {
        if !is_host_active(h.clone()) {
            continue;
        }
        let element = get_element(h.0, &hcac_raw);
        if element.is_empty() {
            continue;
        }

        let i = find_in_int_repeated_string_map(&hcac, h.0.into());
        if i != -1 {
            let val = &mut hcac[i as usize].value;
            for e in element {
                val.push(e.to_uppercase());
            }
        } else {
            let mut hca = IntRepeatedStringMap::new();
            hca.set_key(h.0.into());
            for e in element {
                hca.value.push(e.to_uppercase());
            }
            hcac.push(hca);
        }
    }

    hcac
}

/* HCUrlCache */
fn get_hcurlc(host_category_urls: &[(i32, i32, String)]) -> Vec<IntStringMap> {
    let mut hcurl: Vec<IntStringMap> = Vec::new();

    for hcu in host_category_urls {
        let mut hc_url = IntStringMap::new();
        hc_url.set_key(hcu.0.into());
        hc_url.set_value(hcu.2.clone());
        hcurl.push(hc_url);
    }

    hcurl
}

/* HostNetBlockCache */
fn get_hnbc(c: &mut PgConnection, hosts: &[Host]) -> Vec<StringRepeatedIntMap> {
    let mut hnbc: Vec<StringRepeatedIntMap> = Vec::new();
    let netblocks_and_hosts = get_netblocks(c);
    let debug = DEBUG.load(Ordering::SeqCst);

    CALL_COUNT.fetch_add(1, Ordering::SeqCst);
    let pb = ProgressBar::new(hosts.len() as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template(
                " Resolving hosts [{elapsed_precise}] {wide_bar:.cyan/blue} {pos:>7}/{len:7} {msg}",
            )
            .unwrap()
            .progress_chars("##-"),
    );
    if debug == 0 {
        pb.set_draw_target(ProgressDrawTarget::hidden());
    }
    for h in hosts {
        pb.inc(1);
        if !is_host_active(h.clone()) {
            continue;
        }
        let nb = get_element(h.0, &netblocks_and_hosts);

        for n in &nb {
            let net = match parse_ip(n.to_string(), h.14.clone()) {
                Ok(net) => net,
                _ => continue,
            };

            for key in net {
                let i = find_in_string_repeated_int_map(&hnbc, &key.to_string());
                if i != -1 {
                    let val = &mut hnbc[i as usize].value;
                    val.push(h.0.into());
                } else {
                    let mut netblock_cache = StringRepeatedIntMap::new();
                    netblock_cache.set_key(key.to_string());
                    netblock_cache.value.push(h.0.into());
                    hnbc.push(netblock_cache);
                }
            }
        }
    }
    pb.finish_with_message("done");

    hnbc
}

/* RepoArchToDirectoryName */
fn get_ratdn(
    c: &mut PgConnection,
    directories: &[db::models::Directory],
    repositories: &[Repository],
) -> Vec<StringStringMap> {
    let mut ratdn: Vec<StringStringMap> = Vec::new();

    let arches = get_arches(c);

    for d in directories {
        let mut found_repos: Vec<Repository> = Vec::new();
        for r in repositories {
            if r.0.is_none() || r.3.is_none() || r.4.is_none() {
                continue;
            }
            if r.0.as_ref().unwrap().is_empty() {
                continue;
            }
            if r.4.unwrap() == d.id {
                found_repos.push(r.clone());
            }
        }

        if found_repos.is_empty() {
            continue;
        }

        for r in found_repos {
            let mut key = String::new();
            key.push_str(r.0.as_ref().unwrap());
            key.push('+');
            let mut a_id: i32 = -1;
            let mut i: i32 = -1;
            for a in &arches {
                i += 1;
                if r.3.unwrap() == a.0 {
                    a_id = i;
                    break;
                }
            }
            if a_id == -1 {
                continue;
            }
            key.push_str(&arches[a_id as usize].1);

            let mut repo = StringStringMap::new();

            repo.set_key(key);
            repo.set_value(d.name.clone());
            ratdn.push(repo);
        }
    }

    ratdn
}

/* MirrorListCache */
fn get_mlc(
    c: &mut PgConnection,
    hosts: &[Host],
    directories: &[db::models::Directory],
    host_category_urls: &[(i32, i32, String)],
) -> (Vec<MirrorListCacheType>, Vec<FileDetailsCacheDirectoryType>) {
    let mut mlc: Vec<MirrorListCacheType> = Vec::new();
    let mut fdcdc: Vec<FileDetailsCacheDirectoryType> = Vec::new();

    let categories = get_categories(c);
    let host_categories = get_host_categories(c);
    let category_directories = get_category_directories(c);
    let host_category_dirs = get_host_category_dirs(c);
    let file_details = get_file_details(c);

    // HashMap<category_id, top_dir_len>
    let mut topdir_hash: HashMap<i32, i32> = HashMap::new();
    // HashMap<category_id, Vec<hostid>>
    let mut host_cat_hash: HashMap<i32, Vec<(i64, i64)>> = HashMap::new();
    // HashMap<category_id, always_up2date>
    let mut host_cat_id_hash: HashMap<i32, bool> = HashMap::new();
    // HashMap<host_category_id, Vec<host_category_url_id>>
    let mut hcurl_cat_url_id_hash: HashMap<i64, Vec<i64>> = HashMap::new();
    // HashMap<host_category_url_id, url>
    let mut hcurl_url_id_hash: HashMap<i64, String> = HashMap::new();
    // HashMap<directory_id, Vec<hc_id>
    let mut hcdir_hc_id_hash: HashMap<i32, Vec<i32>> = HashMap::new();

    for hcdir in host_category_dirs {
        let key = hcdir.1;
        let hc_id = hcdir.0;

        let val: &mut Vec<i32> = match hcdir_hc_id_hash.get_mut(&key) {
            Some(v) => &mut *v,
            None => {
                hcdir_hc_id_hash.insert(key, Vec::new());
                &mut *hcdir_hc_id_hash.get_mut(&key).unwrap()
            }
        };
        val.push(hc_id);
    }

    for hcurl in host_category_urls {
        let key: i64 = hcurl.1.into();
        let id: i64 = hcurl.0.into();
        let val: &mut Vec<i64> = match hcurl_cat_url_id_hash.get_mut(&key) {
            Some(v) => &mut *v,
            None => {
                hcurl_cat_url_id_hash.insert(key, Vec::new());
                &mut *hcurl_cat_url_id_hash.get_mut(&key).unwrap()
            }
        };
        val.push(id);
        hcurl_url_id_hash.insert(id, hcurl.2.clone());
    }

    for c in &categories {
        for d in directories {
            if c.1 == d.id {
                topdir_hash.insert(c.0, d.name.len().try_into().unwrap());
            }
        }
    }

    for hc in &host_categories {
        let key = match hc.2 {
            Some(k) => k,
            _ => continue,
        };
        let id = match hc.1 {
            Some(i) => i,
            _ => continue,
        };
        let val: &mut Vec<(i64, i64)> = match host_cat_hash.get_mut(&key) {
            Some(v) => &mut *v,
            None => {
                host_cat_hash.insert(key, Vec::new());
                &mut *host_cat_hash.get_mut(&key).unwrap()
            }
        };
        val.push((id.into(), hc.0.into()));
        host_cat_id_hash.insert(hc.0, hc.3);
    }

    let debug = DEBUG.load(Ordering::SeqCst);
    CALL_COUNT.fetch_add(1, Ordering::SeqCst);

    let pb = ProgressBar::new(directories.len() as u64);
    pb.set_style(ProgressStyle::default_bar()
        .template(" Looping over directories [{elapsed_precise}] {wide_bar:.cyan/blue} {pos:>7}/{len:7} {msg}")
        .unwrap()
        .progress_chars("##-"));
    if debug == 0 {
        pb.set_draw_target(ProgressDrawTarget::hidden());
    }
    for (d_counter, d) in directories.iter().enumerate() {
        if d_counter % 100 == 0 {
            pb.inc(100);
        }

        for fd in &file_details {
            if fd.0 == d.id {
                let mut i = find_in_file_details_cache_directory_cache(&fdcdc, &d.name);
                if i == -1 {
                    let mut tmp = FileDetailsCacheDirectoryType::new();
                    tmp.set_directory(d.name.clone());
                    fdcdc.push(tmp.clone());
                    i = find_in_file_details_cache_directory_cache(&fdcdc, &d.name);
                }
                let f: &mut FileDetailsCacheDirectoryType = &mut fdcdc[i as usize];
                let fdcfc = &mut f.FileDetailsCacheFiles;
                i = find_in_file_details_cache_files_cache(fdcfc, &fd.1);
                if i == -1 {
                    let mut tmp = FileDetailsCacheFilesType::new();
                    tmp.set_filename(fd.1.clone());
                    fdcfc.push(tmp.clone());
                    i = find_in_file_details_cache_files_cache(fdcfc, &fd.1);
                }
                let fdcf: &mut FileDetailsCacheFilesType = &mut fdcfc[i as usize];
                let fdc = &mut fdcf.FileDetails;
                let mut file_detail_type = FileDetailsType::new();
                if let Some(ts) = fd.2 {
                    file_detail_type.set_TimeStamp(ts.try_into().unwrap());
                } else {
                    file_detail_type.set_TimeStamp(0);
                }
                if let Some(size) = fd.3 {
                    file_detail_type.set_Size(size.try_into().unwrap());
                } else {
                    file_detail_type.set_Size(0);
                }
                if let Some(sha1) = &fd.4 {
                    file_detail_type.set_SHA1(sha1.clone());
                }
                if let Some(md5) = &fd.5 {
                    file_detail_type.set_MD5(md5.clone());
                }
                if let Some(sha256) = &fd.6 {
                    file_detail_type.set_SHA256(sha256.clone());
                }
                if let Some(sha512) = &fd.7 {
                    file_detail_type.set_SHA512(sha512.clone());
                }
                fdc.push(file_detail_type);
            }
        }

        // Check if this directory belongs to a category
        let mut category_id: i32 = -1;
        for cd in &category_directories {
            if cd.1 == d.id {
                category_id = cd.0;
                break;
            }
        }
        if category_id == -1 {
            continue;
        }

        if !topdir_hash.contains_key(&category_id) {
            continue;
        }

        // A category that is not attached to any host (e.g. after it has been
        // removed from all mirrors) has nothing to list: skip its directories
        // instead of panicking on the missing host_cat_hash entry below.
        if !host_cat_hash.contains_key(&category_id) {
            continue;
        }

        let mut ml = MirrorListCacheType::new();
        ml.set_directory(d.name.clone());
        /* This only works as long as there are not UTF-8 characters in the path names. */
        let dirname = String::from(&d.name.clone());
        let top_len: usize = match topdir_hash[&category_id] as usize > 0
            && dirname.len() > topdir_hash[&category_id].try_into().unwrap()
            && dirname.as_bytes()[topdir_hash[&category_id] as usize] == b'/'
        {
            true => {
                /* One more to remove the leading slash of the subpath */
                (topdir_hash[&category_id] + 1) as usize
            }
            false => topdir_hash[&category_id] as usize,
        };
        let subpath: String = if top_len > dirname.len() {
            String::new()
        } else {
            String::from_utf8_lossy(&dirname.as_bytes()[top_len..]).to_string()
        };
        ml.set_Subpath(subpath);
        let mut global: Vec<i64> = Vec::new();
        let mut by_country: Vec<StringRepeatedIntMap> = Vec::new();
        let mut by_internet2: Vec<StringRepeatedIntMap> = Vec::new();
        let mut by_hostid: Vec<IntRepeatedIntMap> = Vec::new();
        for (h_id, hc_id) in &host_cat_hash[&category_id] {
            let always_up2date: bool = host_cat_id_hash[&(*hc_id as i32)];
            let host = get_host(*h_id as i32, hosts);
            if !(always_up2date || hcdir_hc_id_hash.contains_key(&d.id)) {
                continue;
            }
            let mut up2date = false;
            if !always_up2date {
                for hcdir in &hcdir_hc_id_hash[&d.id] {
                    if *hcdir as i64 == *hc_id {
                        up2date = true;
                        break;
                    }
                }
            }

            if !(always_up2date || up2date) {
                continue;
            }

            if !is_host_active(host.clone()) {
                continue;
            }

            // All possible mirrors are part of by_hostid
            if hcurl_cat_url_id_hash.contains_key(hc_id) {
                let hcurl_ids = &hcurl_cat_url_id_hash[hc_id];
                let mut hcurl_id = IntRepeatedIntMap::new();
                hcurl_id.set_key(*h_id);
                hcurl_id.value = hcurl_ids.to_vec();
                by_hostid.push(hcurl_id);
            }

            // Private mirrors can still select to be available via Internet2
            if is_host_private(&host) && !host.13 {
                continue;
            }

            if host.5.is_some() && host.12 {
                let country: String = host.clone().5.unwrap().to_string().to_uppercase();
                let i = find_in_string_repeated_int_map(&by_internet2, &country);
                if i != -1 {
                    let val = &mut by_internet2[i as usize].value;
                    val.push(*h_id);
                } else {
                    let mut bi = StringRepeatedIntMap::new();
                    bi.set_key(country);
                    let val = &mut bi.value;
                    val.push(*h_id);
                    by_internet2.push(bi);
                }
            }

            // But a private mirror should never be added to 'Global'
            if is_host_private(&host) {
                continue;
            }

            global.push(*h_id);

            if host.5.is_none() {
                continue;
            }

            let country: String = host.clone().5.unwrap().to_string().to_uppercase();
            let i = find_in_string_repeated_int_map(&by_country, &country);
            if i != -1 {
                let val = &mut by_country[i as usize].value;
                val.push(*h_id);
            } else {
                let mut bc = StringRepeatedIntMap::new();
                bc.set_key(country);
                let val = &mut bc.value;
                val.push(*h_id);
                by_country.push(bc);
            }
        }
        ml.Global = global;
        ml.ByCountry = by_country;
        ml.ByCountryInternet2 = by_internet2;
        ml.ByHostId = by_hostid;

        /* Not setting OrderedMirrorList as the rust mirrorlist-server does not read it. */

        mlc.push(ml);
    }
    pb.finish_with_message("done");
    (mlc, fdcdc)
}

/// Make the directories below the target of a directory alias available
/// below the name of the alias.
///
/// For the alias `pub/epel/10z` of the directory `pub/epel/10.3` the entry
/// of `pub/epel/10.3/Everything` is copied to `pub/epel/10z/Everything`. The
/// copy keeps the mirrors and the `Subpath` of the original. The
/// mirrorlist-server therefore answers a request for the alias with URLs
/// which contain `10.3`. Such a URL also works on a mirror which does not
/// have the symbolic link.
fn add_directory_aliases(
    aliases: &[(String, i32)],
    directories: &[db::models::Directory],
    mlc: &mut Vec<MirrorListCacheType>,
    fdcdc: &mut Vec<FileDetailsCacheDirectoryType>,
) {
    let names: HashMap<i32, &str> = directories
        .iter()
        .map(|d| (d.id, d.name.as_str()))
        .collect();
    let mut mlc_index: HashMap<String, usize> = mlc
        .iter()
        .enumerate()
        .map(|(i, m)| (m.directory().to_string(), i))
        .collect();
    let mut fdcdc_index: HashMap<String, usize> = fdcdc
        .iter()
        .enumerate()
        .map(|(i, f)| (f.directory().to_string(), i))
        .collect();

    for (alias, directory_id) in aliases {
        let target = match names.get(directory_id) {
            Some(t) => *t,
            None => continue,
        };
        let prefix = format!("{target}/");
        let rename = |name: &str| -> Option<String> {
            if name == target {
                return Some(alias.clone());
            }
            name.strip_prefix(&prefix)
                .map(|rest| format!("{alias}/{rest}"))
        };

        let copies: Vec<MirrorListCacheType> = mlc
            .iter()
            .filter_map(|m| {
                rename(m.directory()).map(|n| {
                    let mut copy = m.clone();
                    copy.set_directory(n);
                    copy
                })
            })
            .collect();
        for copy in copies {
            // The database can still contain a directory with the name of
            // the alias, from the time before the directory on the primary
            // mirror was replaced with a symbolic link. Mirrors no longer
            // report such a directory, so the copy replaces its entry.
            match mlc_index.get(copy.directory()) {
                Some(i) => mlc[*i] = copy,
                None => {
                    mlc_index.insert(copy.directory().to_string(), mlc.len());
                    mlc.push(copy);
                }
            }
        }

        let copies: Vec<FileDetailsCacheDirectoryType> = fdcdc
            .iter()
            .filter_map(|f| {
                rename(f.directory()).map(|n| {
                    let mut copy = f.clone();
                    copy.set_directory(n);
                    copy
                })
            })
            .collect();
        for copy in copies {
            match fdcdc_index.get(copy.directory()) {
                Some(i) => fdcdc[*i] = copy,
                None => {
                    fdcdc_index.insert(copy.directory().to_string(), fdcdc.len());
                    fdcdc.push(copy);
                }
            }
        }
    }
}

/* RepositoryRedirectCache */
fn get_rrc(c: &mut PgConnection) -> Vec<StringStringMap> {
    let mut rrc: Vec<StringStringMap> = Vec::new();

    let rrc_raw = get_repository_redirects(c);

    for rr in rrc_raw {
        if let Some(value) = rr.1 {
            let mut r = StringStringMap::new();
            r.set_key(rr.0.clone());
            r.set_value(value.clone());
            rrc.push(r);
        }
    }

    rrc
}

/* NetblockCountryCache */
fn get_ncc(c: &mut PgConnection) -> Vec<StringStringMap> {
    let mut ncc: Vec<StringStringMap> = Vec::new();

    let ncc_raw = get_netblock_countries(c);

    for nc in ncc_raw {
        let mut e = StringStringMap::new();
        e.set_key(nc.0.clone());
        e.set_value(nc.1.clone());
        ncc.push(e);
    }

    ncc
}

/* CountryContinentRedirectCache */
fn get_ccrc(c: &mut PgConnection) -> Vec<StringStringMap> {
    let mut ccrc: Vec<StringStringMap> = Vec::new();

    let ccrc_raw = get_country_continent_redirects(c);

    for ccr in ccrc_raw {
        let mut cc = StringStringMap::new();
        cc.set_key(ccr.0.clone());
        cc.set_value(ccr.1.clone());
        ccrc.push(cc);
    }

    ccrc
}

/* DisabledRepositoryCache */
fn get_drc(repositories: &[Repository]) -> Vec<StringBoolMap> {
    let mut drc: Vec<StringBoolMap> = Vec::new();

    for r in repositories {
        if let Some(key) = &r.0 {
            if r.5 {
                let mut dr = StringBoolMap::new();
                dr.set_key(key.clone());
                dr.set_value(r.5);
                drc.push(dr);
            }
        }
    }

    drc
}

fn print_usage(program: &str, opts: Options) {
    let brief = format!("Usage: {program} [options]");
    print!("{}", opts.usage(&brief));
}

fn main() {
    let mut config_file = String::from("/etc/mirrormanager/generate-mirrorlist-cache.cfg");
    let mut cache_file = String::from("/var/lib/mirrormanager/mirrorlist_cache.proto");
    let args: Vec<String> = env::args().collect();
    let program = args[0].clone();

    let mut opts = Options::new();
    opts.optmulti(
        "o",
        "outfile",
        &format!("protobuf cache file location ({cache_file})"),
        "CACHE",
    );

    opts.optmulti(
        "c",
        "config",
        &format!("configuration file ({config_file})"),
        "CONFIG",
    );

    opts.optflagmulti("d", "debug", "enable debug");

    let matches = match opts.parse(&args[1..]) {
        Ok(m) => m,
        _ => {
            print_usage(&program, opts);
            return;
        }
    };

    if matches.opt_present("outfile") {
        cache_file = matches.opt_strs("outfile")[matches.opt_count("outfile") - 1].to_string();
    }

    if matches.opt_present("config") {
        config_file = matches.opt_strs("config")[matches.opt_count("config") - 1].to_string();
    }

    if matches.opt_present("debug") {
        DEBUG.fetch_add(1, Ordering::SeqCst);
    }

    let connection = &mut pg_conn(config_file);
    let mut mirrorlist = MirrorList::new();

    {
        let now: DateTime<Utc> = Utc::now();
        mirrorlist.set_Time(now.timestamp() as u64);
    }

    let hosts = get_hosts(connection);
    let directories = get_directories(connection);
    let host_category_urls = get_host_category_urls(connection);

    {
        /* HostCountryAllowedCache */
        let hcac = get_hcac(connection, &hosts);
        mirrorlist.HostCountryAllowedCache = hcac;
    }

    {
        /* HCUrlCache */
        let hcurls = get_hcurlc(&host_category_urls);
        mirrorlist.HCUrlCache = hcurls;
    }

    {
        /* HostNetBlockCache */
        let hnbc = get_hnbc(connection, &hosts);
        mirrorlist.HostNetblockCache = hnbc;
    }

    {
        /* HostBandwidthCache */
        let hbc = get_hbc(&hosts);
        mirrorlist.HostBandwidthCache = hbc;
    }

    {
        /* HostCountryCache */
        let hcc = get_hcc(&hosts);
        mirrorlist.HostCountryCache = hcc;
    }

    {
        /* HostAsnCache */
        let hac = get_hac(&hosts);
        mirrorlist.HostAsnCache = hac;
    }

    {
        /* MirrorAsnCache */
        let mac = get_mac(&hosts);
        mirrorlist.MirrorAsnCache = mac;
    }

    {
        /* MirrorAddressCache */
        let madc = get_madc(&hosts);
        mirrorlist.MirrorAddressCache = madc;
    }

    {
        /* HostMaxConnectionCache - Not actually used. */
        let hmcc = get_hmcc(&hosts);
        mirrorlist.HostMaxConnectionCache = hmcc;
    }

    {
        /* MirrorListCache */
        let (mut mlc, mut fdc) = get_mlc(connection, &hosts, &directories, &host_category_urls);
        let aliases = get_directory_aliases(connection);
        add_directory_aliases(&aliases, &directories, &mut mlc, &mut fdc);
        mirrorlist.MirrorListCache = mlc;
        mirrorlist.FileDetailsCache = fdc;
    }

    {
        let repositories = get_repositories(connection);
        /* RepoArchToDirectoryName */
        let ratdn = get_ratdn(connection, &directories, &repositories);
        mirrorlist.RepoArchToDirectoryName = ratdn;
        /* DisabledRepositoryCache */
        let drc = get_drc(&repositories);
        mirrorlist.DisabledRepositoryCache = drc;
    }

    {
        /* RepositoryRedirectCache */
        let rrc = get_rrc(connection);
        mirrorlist.RepositoryRedirectCache = rrc;
    }

    {
        /* CountryContinentRedirectCache */
        let ccrc = get_ccrc(connection);
        mirrorlist.CountryContinentRedirectCache = ccrc;
    }

    {
        /* NetblockCountryCache */
        let ncc = get_ncc(connection);
        mirrorlist.NetblockCountryCache = ncc;
    }

    print_step(format!("Writing to {}", cache_file));
    let mut file = match File::create(&cache_file) {
        Ok(file) => file,
        _ => {
            println!("Error opening file {}", cache_file);
            process::exit(1);
        }
    };
    let mut cos = CodedOutputStream::new(&mut file);
    let ret = mirrorlist.write_to(&mut cos);
    if let Err(e) = ret {
        println!("Error writing to file {} : {:#?}", cache_file, e);
        process::exit(1);
    }
    cos.flush().unwrap();
}

#[cfg(test)]
mod generate_mirrorlist_cache_test;
