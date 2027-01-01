use super::*;
use crate::common::protos::mirrormanager::{
    FileDetailsCacheDirectoryType, FileDetailsCacheFilesType, IntRepeatedIntMap,
};
use hyper::body;
use tempfile::tempdir;
use tokio::runtime::Runtime;

#[test]
fn metalink_header_test() {
    let mut start = String::new();
    let mut end = String::new();
    start.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    start.push_str("<metalink version=\"3.0\" xmlns=\"http://www.metalinker.org/\"");
    start.push_str(" type=\"dynamic\"");
    start.push_str(" pubdate=\"");
    end.push_str("\" generator=\"mirrormanager\"");
    end.push_str(" xmlns:mm0=\"http://fedorahosted.org/mirrormanager\"");
    end.push_str(">\n");
    let s = metalink_header();
    assert!(s.contains(&start));
    assert!(s.contains(&end));
}

#[test]
fn metalink_failuredoc_test() {
    let mut start = String::new();
    let mut end = String::new();
    let test = String::from("metalink failure test");
    start.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    start.push_str("<metalink version=\"3.0\" xmlns=\"http://www.metalinker.org/\"");
    start.push_str(" type=\"dynamic\"");
    start.push_str(" pubdate=\"");
    end.push_str("\" generator=\"mirrormanager\"");
    end.push_str(" xmlns:mm0=\"http://fedorahosted.org/mirrormanager\"");
    end.push_str(">\n");
    let s = metalink_failuredoc(test.clone());
    assert!(s.contains(&start));
    assert!(s.contains(&end));
    let result = format!("<!-- {}\n-->\n</metalink>\n", test);
    assert!(s.contains(&result));
}

#[test]
fn find_in_ip_tree_test() {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("global");
    let mut file = File::create(&file_path).unwrap();
    writeln!(file, "134.107.226.0/23 5520").unwrap();
    writeln!(file, "134.108.0.0/16 553").unwrap();
    writeln!(file, "134.109.0.0/16 680").unwrap();
    writeln!(file, "134.110.0.0/16 680").unwrap();
    writeln!(file, "134.111.0.0/16 394990").unwrap();
    writeln!(file, "134.112.0.0/16 10455").unwrap();
    writeln!(file, "2001:07c0::/29 553").unwrap();
    file.flush().unwrap();
    let asn_cache = create_ip_tree(file_path.to_str().unwrap());
    let mut ip = IpAddr::from_str("134.108.34.134").unwrap();
    let mut result = find_in_ip_tree(&asn_cache, &ip);
    assert!(result.0.is_ipv4());
    assert!(!result.0.is_ipv6());
    assert_eq!(result.1, "553");
    ip = IpAddr::from_str("127.0.0.1").unwrap();
    result = find_in_ip_tree(&asn_cache, &ip);
    assert_eq!(result.1, "");
    ip = IpAddr::from_str("2001:7c0:700:1234::4321").unwrap();
    result = find_in_ip_tree(&asn_cache, &ip);
    assert!(!result.0.is_ipv4());
    assert!(result.0.is_ipv6());
    assert_eq!(result.1, "553");
    drop(file);
    dir.close().unwrap();
}

pub async fn read_response_body(res: Response<Body>) -> Result<String, hyper::Error> {
    let bytes = body::to_bytes(res.into_body()).await?;
    Ok(String::from_utf8(bytes.to_vec()).expect("response was not valid utf-8"))
}

#[test]
fn do_mirrorlist_test() {
    let mut mirrorlist = MirrorList::new();
    let mut mlc: Vec<MirrorListCacheType> = Vec::new();
    let mut ml1 = MirrorListCacheType::new();
    ml1.set_directory("directory/level/three".to_string());
    let mut ml2 = MirrorListCacheType::new();
    ml2.set_directory("directory/level/three/repodata".to_string());

    let global: Vec<i64> = vec![1, 42, 100];
    ml1.Global = global.clone();
    ml2.Global = global;

    let mut by_hostid: Vec<IntRepeatedIntMap> = Vec::new();
    let mut hcurl_id = IntRepeatedIntMap::new();
    hcurl_id.key = Some(42);
    hcurl_id.value = vec![421, 422, 423];
    by_hostid.push(hcurl_id);

    hcurl_id = IntRepeatedIntMap::new();
    hcurl_id.key = Some(1);
    hcurl_id.value = vec![11, 12, 13];
    by_hostid.push(hcurl_id);

    hcurl_id = IntRepeatedIntMap::new();
    hcurl_id.key = Some(100);
    hcurl_id.value = vec![1001, 1002, 1003];
    by_hostid.push(hcurl_id);

    ml1.ByHostId = by_hostid.clone();
    ml2.ByHostId = by_hostid;

    let mut by_country: Vec<StringRepeatedIntMap> = Vec::new();
    let mut bc = StringRepeatedIntMap::new();
    bc.key = Some("SE".to_string());
    bc.value = vec![42];
    by_country.push(bc);
    ml1.ByCountry = by_country.clone();
    ml2.ByCountry = by_country;

    mlc.push(ml1);
    mirrorlist.MirrorListCache = mlc.clone();

    let mut hbc: Vec<IntIntMap> = Vec::new();
    let mut hb = IntIntMap::new();
    hb.set_key(1);
    hb.set_value(100);
    hbc.push(hb);
    hb = IntIntMap::new();
    hb.set_key(42);
    hb.set_value(83);
    hbc.push(hb);
    hb = IntIntMap::new();
    hb.set_key(100);
    hb.set_value(1000);
    hbc.push(hb);

    mirrorlist.HostBandwidthCache = hbc;

    let mut hcurl: Vec<IntStringMap> = Vec::new();
    let vec = vec![11, 12, 13, 1001, 1002, 1003, 421, 422, 423];
    for id in vec {
        let mut hc_url = IntStringMap::new();
        hc_url.set_key(id.into());
        hc_url.set_value(format!("http://hcurl{id}/test-{id}"));
        hcurl.push(hc_url);
    }
    mirrorlist.HCUrlCache = hcurl;

    let mut request = Request::new(Body::empty());

    let remote = IpAddr::from_str("134.108.34.134").unwrap();

    let dir = tempdir().unwrap();
    let file_path = dir.path().join("global");
    let mut file = File::create(&file_path).unwrap();
    writeln!(file, "134.107.226.0/23 5520").unwrap();
    writeln!(file, "134.108.0.0/16 553").unwrap();
    writeln!(file, "134.109.0.0/16 680").unwrap();
    writeln!(file, "134.110.0.0/16 680").unwrap();
    writeln!(file, "89.160.20.112/124 131313").unwrap();
    writeln!(file, "134.111.0.0/16 394990").unwrap();
    writeln!(file, "134.112.0.0/16 10455").unwrap();
    writeln!(file, "2001:07c0::/29 553").unwrap();
    file.flush().unwrap();

    let asn_cache = create_ip_tree(file_path.to_str().unwrap());
    let geoip_reader =
        maxminddb::Reader::open_readfile("testdata/GeoIP2-Country-Test.mmdb").unwrap();
    let cc: HashMap<String, String> = HashMap::new();
    let log_file = File::create(dir.path().join("join")).unwrap();

    let mirror_addresses = MirrorAddressIndex::from_cache(&mirrorlist.MirrorAddressCache);
    let mut p = DoMirrorlist {
        mirrorlist: &mirrorlist.clone(),
        mirror_addresses: &mirror_addresses,
        remote: &remote,
        asn_cache: &asn_cache,
        geoip: &geoip_reader,
        cc: &cc,
        log_file: &log_file,
        minimum: 5,
    };

    let mut response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 404);
    assert_eq!(
        Runtime::new()
            .unwrap()
            .block_on(read_response_body(response))
            .unwrap(),
        "We don't serve their kind here!"
    );

    request = Request::new(Body::empty());
    *request.uri_mut() = "/mirrorlist".parse().unwrap();
    response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 200);
    assert_eq!(
        Runtime::new()
            .unwrap()
            .block_on(read_response_body(response))
            .unwrap(),
        "# either path=, or repo= and arch= must be specified"
    );

    request = Request::new(Body::empty());
    *request.uri_mut() = "/metalink".parse().unwrap();
    response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-type"],
        "application/metalink+xml"
    );
    assert!(Runtime::new()
        .unwrap()
        .block_on(read_response_body(response))
        .unwrap()
        .contains("<!-- # either path=, or repo= and arch= must be specified\n-->\n</metalink>\n"));

    request = Request::new(Body::empty());
    *request.uri_mut() = "/mirrorlist?path=n/a".parse().unwrap();
    response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 404);
    assert_eq!(
        Runtime::new()
            .unwrap()
            .block_on(read_response_body(response))
            .unwrap(),
        "error: invalid path"
    );

    request = Request::new(Body::empty());
    *request.uri_mut() = "/mirrorlist?path=directory/level/three&ip=10.11.12.331"
        .parse()
        .unwrap();
    response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 500);
    assert_eq!(
        Runtime::new()
            .unwrap()
            .block_on(read_response_body(response))
            .unwrap(),
        "Cannot parse client IP address. Aborting."
    );

    request = Request::new(Body::empty());
    *request.uri_mut() = "/mirrorlist?path=directory/level/three&country=sE"
        .parse()
        .unwrap();
    response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 200);
    assert_eq!(
        Runtime::new()
            .unwrap()
            .block_on(read_response_body(response))
            .unwrap(),
        "# path = directory/level/three country = sE \nhttp://hcurl421/test-421/\n"
    );

    request = Request::new(Body::empty());
    *request.uri_mut() = "/mirrorlist?path=directory/level/three&ip=89.160.20.113"
        .parse()
        .unwrap();
    p.minimum = 1;
    response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 200);
    assert_eq!(
        Runtime::new()
            .unwrap()
            .block_on(read_response_body(response))
            .unwrap(),
        "# path = directory/level/three country = SE \nhttp://hcurl421/test-421/\n"
    );

    request = Request::new(Body::empty());
    *request.uri_mut() = "/mirrorlist?path=directory/level/three&ip=89.160.20.113"
        .parse()
        .unwrap();
    p.minimum = 2;
    response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 200);
    assert!(Runtime::new()
            .unwrap()
            .block_on(read_response_body(response))
            .unwrap()
            .contains("# path = directory/level/three country = SE country = global \nhttp://hcurl421/test-421/\nhttp://hcurl"));

    request = Request::new(Body::empty());
    *request.uri_mut() = "/metalink?repo=repo-name&arch=arch-name&ip=89.160.20.113"
        .parse()
        .unwrap();
    response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 404);
    assert!(Runtime::new()
        .unwrap()
        .block_on(read_response_body(response))
        .unwrap()
        .contains("# repo = repo-name arch = arch-name error: invalid repo or arch"));

    let mut repo = StringStringMap::new();

    repo.set_key("repo-name+arch-name".to_string());
    repo.set_value("directory/level/three".to_string());
    let ratdn: Vec<StringStringMap> = vec![repo];
    mirrorlist.RepoArchToDirectoryName = ratdn;

    request = Request::new(Body::empty());
    *request.uri_mut() = "/metalink?repo=repo-name&arch=arch-name&ip=89.160.20.113"
        .parse()
        .unwrap();
    let m_tmp1 = &mirrorlist.clone();
    p.mirrorlist = m_tmp1;
    response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 500);
    assert!(Runtime::new()
        .unwrap()
        .block_on(read_response_body(response))
        .unwrap()
        .contains("mirrorlist cache index out of range, you broke it!"));

    mlc.push(ml2);
    mirrorlist.MirrorListCache = mlc;

    request = Request::new(Body::empty());
    *request.uri_mut() = "/metalink?repo=repo-name&arch=arch-name&ip=89.160.20.113"
        .parse()
        .unwrap();
    let m_tmp2 = &mirrorlist.clone();
    p.mirrorlist = m_tmp2;
    response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 404);
    assert!(Runtime::new()
        .unwrap()
        .block_on(read_response_body(response))
        .unwrap()
        .contains("repomd.xml not found or has not metalink"));

    let mut fdcdc: Vec<FileDetailsCacheDirectoryType> = Vec::new();
    let mut fdcd = FileDetailsCacheDirectoryType::new();
    fdcd.set_directory("directory/level/three/repodata".to_string());
    fdcdc.push(fdcd);

    let f: &mut FileDetailsCacheDirectoryType = &mut fdcdc[0];
    let fdcfc = &mut f.FileDetailsCacheFiles;
    let mut fdcf = FileDetailsCacheFilesType::new();
    fdcf.set_filename("repomd.xml".to_string());
    fdcfc.push(fdcf);

    let fdcf: &mut FileDetailsCacheFilesType = &mut fdcfc[0];
    let fdc = &mut fdcf.FileDetails;
    let mut file_detail_type = FileDetailsType::new();
    file_detail_type.set_Size(3);
    file_detail_type.set_TimeStamp(17);
    file_detail_type.set_MD5("MD5555".to_string());
    fdc.push(file_detail_type);

    mirrorlist.FileDetailsCache = fdcdc;

    request = Request::new(Body::empty());
    *request.uri_mut() = "/metalink?repo=repo-name&arch=arch-name&ip=89.160.20.113"
        .parse()
        .unwrap();
    p.mirrorlist = &mirrorlist;
    response = do_mirrorlist(request, &mut p);
    println!("{response:#?}");
    assert_eq!(response.status(), 200);
    let response_body = Runtime::new()
        .unwrap()
        .block_on(read_response_body(response))
        .unwrap();
    assert!(response_body.contains("<hash type=\"md5\">MD5555</hash>"));

    assert!(response_body.contains("<mm0:timestamp>17</mm0:timestamp>"));

    assert!(response_body.contains("<size>3</size>"));

    assert!(response_body.contains("<file name=\"repomd.xml\">"));

    drop(file);
    drop(log_file);
    dir.close().unwrap();
}

#[test]
fn netblock_host_at_index_zero_test() {
    // Regression test for off-by-one error:
    // find_in_int_repeated_int_map() returns a 0-based index (-1 when not
    // found). The old code used "> 0" which incorrectly excluded hosts
    // found at index 0 in ByHostId from netblock results.
    let mut mirrorlist = MirrorList::new();
    let mut mlc: Vec<MirrorListCacheType> = Vec::new();
    let mut ml1 = MirrorListCacheType::new();
    ml1.set_directory("test/netblock/path".to_string());

    // Host 42 is at index 0 in ByHostId — this is the case the bug missed
    let mut by_hostid: Vec<IntRepeatedIntMap> = Vec::new();
    let mut hcurl_id = IntRepeatedIntMap::new();
    hcurl_id.key = Some(42);
    hcurl_id.value = vec![421];
    by_hostid.push(hcurl_id);

    hcurl_id = IntRepeatedIntMap::new();
    hcurl_id.key = Some(99);
    hcurl_id.value = vec![991];
    by_hostid.push(hcurl_id);

    ml1.ByHostId = by_hostid;
    mlc.push(ml1);
    mirrorlist.MirrorListCache = mlc;

    // Set up HostNetblockCache so that 10.0.0.0/8 maps to host 42
    let mut hnb = StringRepeatedIntMap::new();
    hnb.key = Some("10.0.0.0/8".to_string());
    hnb.value = vec![42];
    mirrorlist.HostNetblockCache = vec![hnb];

    let mut hbc: Vec<IntIntMap> = Vec::new();
    let mut hb = IntIntMap::new();
    hb.set_key(42);
    hb.set_value(100);
    hbc.push(hb);
    hb = IntIntMap::new();
    hb.set_key(99);
    hb.set_value(100);
    hbc.push(hb);
    mirrorlist.HostBandwidthCache = hbc;

    let mut hcurl: Vec<IntStringMap> = Vec::new();
    let mut hc_url = IntStringMap::new();
    hc_url.set_key(421);
    hc_url.set_value("http://mirror42.example.com/pub".to_string());
    hcurl.push(hc_url);
    hc_url = IntStringMap::new();
    hc_url.set_key(991);
    hc_url.set_value("http://mirror99.example.com/pub".to_string());
    hcurl.push(hc_url);
    mirrorlist.HCUrlCache = hcurl;

    let dir = tempdir().unwrap();
    let file_path = dir.path().join("global");
    let mut file = File::create(&file_path).unwrap();
    // Use a different subnet so ASN lookup does not match 10.0.0.1
    writeln!(file, "192.168.0.0/16 12345").unwrap();
    file.flush().unwrap();

    let asn_cache = create_ip_tree(file_path.to_str().unwrap());
    let geoip_reader =
        maxminddb::Reader::open_readfile("testdata/GeoIP2-Country-Test.mmdb").unwrap();
    let cc: HashMap<String, String> = HashMap::new();
    let log_file = File::create(dir.path().join("log")).unwrap();

    // Client IP 10.0.0.1 is inside the 10.0.0.0/8 netblock
    let remote = IpAddr::from_str("10.0.0.1").unwrap();

    let mirror_addresses = MirrorAddressIndex::from_cache(&mirrorlist.MirrorAddressCache);
    let mut p = DoMirrorlist {
        mirrorlist: &mirrorlist,
        mirror_addresses: &mirror_addresses,
        remote: &remote,
        asn_cache: &asn_cache,
        geoip: &geoip_reader,
        cc: &cc,
        log_file: &log_file,
        minimum: 1,
    };

    let mut request = Request::new(Body::empty());
    *request.uri_mut() = "/mirrorlist?path=test/netblock/path&ip=10.0.0.1"
        .parse()
        .unwrap();
    let response = do_mirrorlist(request, &mut p);
    assert_eq!(response.status(), 200);
    let body = Runtime::new()
        .unwrap()
        .block_on(read_response_body(response))
        .unwrap();
    // Host 42 (at ByHostId index 0) must appear via netblock preference
    assert!(
        body.contains("Using preferred netblock"),
        "Expected netblock header but got: {}",
        body
    );
    assert!(
        body.contains("http://mirror42.example.com/pub/"),
        "Expected host 42 URL in response but got: {}",
        body
    );

    drop(file);
    drop(log_file);
    dir.close().unwrap();
}

struct ExclusionEnv {
    mirrorlist: MirrorList,
    addresses: MirrorAddressIndex,
    asn_cache: (
        IpLookupTable<Ipv4Addr, String>,
        IpLookupTable<Ipv6Addr, String>,
    ),
    geoip: Reader<Vec<u8>>,
    cc: HashMap<String, String>,
    dir: tempfile::TempDir,
}

fn exclusion_mirrorlist() -> MirrorList {
    let mut mirrorlist = MirrorList::new();
    let mut ml = MirrorListCacheType::new();
    ml.set_directory("test/exclusion/path".to_string());
    ml.Global = vec![101, 102, 103, 104];

    let mut by_hostid: Vec<IntRepeatedIntMap> = Vec::new();
    for (host, hcurl) in [(101, 1011), (102, 1021), (103, 1031), (104, 1041)] {
        let mut entry = IntRepeatedIntMap::new();
        entry.key = Some(host);
        entry.value = vec![hcurl];
        by_hostid.push(entry);
    }
    ml.ByHostId = by_hostid;

    // Reserved country codes: host 104 shares XB with host 102.
    let mut by_country: Vec<StringRepeatedIntMap> = Vec::new();
    for (country, hosts) in [("XA", vec![101]), ("XB", vec![102, 104]), ("XC", vec![103])] {
        let mut entry = StringRepeatedIntMap::new();
        entry.key = Some(country.to_string());
        entry.value = hosts;
        by_country.push(entry);
    }
    ml.ByCountry = by_country;
    let mut ml_repodata = ml.clone();
    ml_repodata.set_directory("test/exclusion/path/repodata".to_string());
    mirrorlist.MirrorListCache = vec![ml, ml_repodata];

    let mut hbc: Vec<IntIntMap> = Vec::new();
    for host in [101, 102, 103, 104] {
        let mut entry = IntIntMap::new();
        entry.set_key(host);
        entry.set_value(100);
        hbc.push(entry);
    }
    mirrorlist.HostBandwidthCache = hbc;

    let mut hcurl: Vec<IntStringMap> = Vec::new();
    for (hcurl_id, name) in [(1011, "xa"), (1021, "xb"), (1031, "xc"), (1041, "xb6")] {
        let mut entry = IntStringMap::new();
        entry.set_key(hcurl_id);
        entry.set_value(format!("http://mirror-{name}.example/pub"));
        hcurl.push(entry);
    }
    mirrorlist.HCUrlCache = hcurl;

    // Legacy cache used for mirrors found by the client's ASN: only hosts
    // that opted into ASN clients are in here (host 104 is deliberately not).
    let mut host_asn: Vec<IntRepeatedIntMap> = Vec::new();
    for (asn, host) in [(64500, 101), (64501, 102), (64502, 103)] {
        let mut entry = IntRepeatedIntMap::new();
        entry.key = Some(asn);
        entry.value = vec![host];
        host_asn.push(entry);
    }
    mirrorlist.HostAsnCache = host_asn;

    // ASN of every mirror itself, including host 104.
    let mut mirror_asn: Vec<IntRepeatedIntMap> = Vec::new();
    for (asn, host) in [(64500, 101), (64501, 102), (64502, 103), (64503, 104)] {
        let mut entry = IntRepeatedIntMap::new();
        entry.key = Some(asn);
        entry.value = vec![host];
        mirror_asn.push(entry);
    }
    mirrorlist.MirrorAsnCache = mirror_asn;

    // Resolved addresses of the mirrors themselves (IPv4 and IPv6).
    let mut mirror_addresses: Vec<StringRepeatedIntMap> = Vec::new();
    for (address, host) in [
        ("192.0.2.10/32", 101),
        ("198.51.100.20/32", 102),
        ("203.0.113.30/32", 103),
        ("2001:db8::40/128", 104),
    ] {
        let mut entry = StringRepeatedIntMap::new();
        entry.key = Some(address.to_string());
        entry.value = vec![host];
        mirror_addresses.push(entry);
    }
    mirrorlist.MirrorAddressCache = mirror_addresses;

    // Preferred netblock of host 101 for clients in 172.16.0.0/12.
    let mut host_netblock = StringRepeatedIntMap::new();
    host_netblock.key = Some("172.16.0.0/12".to_string());
    host_netblock.value = vec![101];
    mirrorlist.HostNetblockCache = vec![host_netblock];

    // Client 203.0.113.5 is in country XA without consulting GeoIP.
    let mut nbcc = StringStringMap::new();
    nbcc.set_key("203.0.113.0/24".to_string());
    nbcc.set_value("XA".to_string());
    mirrorlist.NetblockCountryCache = vec![nbcc];

    let mut repo = StringStringMap::new();
    repo.set_key("repo-name+arch-name".to_string());
    repo.set_value("test/exclusion/path".to_string());
    mirrorlist.RepoArchToDirectoryName = vec![repo];

    let mut repo_redirect = StringStringMap::new();
    repo_redirect.set_key("alias-repo".to_string());
    repo_redirect.set_value("repo-name".to_string());
    mirrorlist.RepositoryRedirectCache = vec![repo_redirect];

    let mut fdcd = FileDetailsCacheDirectoryType::new();
    fdcd.set_directory("test/exclusion/path/repodata".to_string());
    let mut fdcf = FileDetailsCacheFilesType::new();
    fdcf.set_filename("repomd.xml".to_string());
    let mut detail = FileDetailsType::new();
    detail.set_Size(3);
    detail.set_TimeStamp(17);
    detail.set_MD5("MD5555".to_string());
    detail.set_SHA1("SHA15555".to_string());
    detail.set_SHA256("SHA2565555".to_string());
    detail.set_SHA512("SHA5125555".to_string());
    fdcf.FileDetails = vec![detail];
    fdcd.FileDetailsCacheFiles = vec![fdcf];
    mirrorlist.FileDetailsCache = vec![fdcd];

    mirrorlist
}

impl ExclusionEnv {
    fn new() -> ExclusionEnv {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("global");
        let mut file = File::create(&file_path).unwrap();
        writeln!(file, "10.0.0.0/8 64500").unwrap();
        file.flush().unwrap();
        let asn_cache = create_ip_tree(file_path.to_str().unwrap());
        let geoip = maxminddb::Reader::open_readfile("testdata/GeoIP2-Country-Test.mmdb").unwrap();
        let cc: HashMap<String, String> = [("XA", "EU"), ("XB", "EU"), ("XC", "AS"), ("XD", "EU")]
            .iter()
            .map(|(country, continent)| (country.to_string(), continent.to_string()))
            .collect();
        let mirrorlist = exclusion_mirrorlist();
        let addresses = MirrorAddressIndex::from_cache(&mirrorlist.MirrorAddressCache);
        ExclusionEnv {
            mirrorlist,
            addresses,
            asn_cache,
            geoip,
            cc,
            dir,
        }
    }

    fn request(&self, uri: &str, minimum: usize) -> Response<Body> {
        let remote = IpAddr::from_str("127.0.0.1").unwrap();
        let log_file = File::create(self.dir.path().join("log")).unwrap();
        let mut p = DoMirrorlist {
            mirrorlist: &self.mirrorlist,
            mirror_addresses: &self.addresses,
            remote: &remote,
            asn_cache: &self.asn_cache,
            geoip: &self.geoip,
            cc: &self.cc,
            log_file: &log_file,
            minimum,
        };
        let mut request = Request::new(Body::empty());
        *request.uri_mut() = uri.parse().unwrap();
        do_mirrorlist(request, &mut p)
    }

    fn fetch(&self, uri: &str) -> String {
        self.fetch_with_minimum(uri, 1)
    }

    fn fetch_with_minimum(&self, uri: &str, minimum: usize) -> String {
        let response = self.request(uri, minimum);
        assert_eq!(response.status(), 200);
        Runtime::new()
            .unwrap()
            .block_on(read_response_body(response))
            .unwrap()
    }
}

const XA_URL: &str = "http://mirror-xa.example/pub/";
const XB_URL: &str = "http://mirror-xb.example/pub/";
const XC_URL: &str = "http://mirror-xc.example/pub/";
const XB6_URL: &str = "http://mirror-xb6.example/pub/";
const EXCLUSION_PATH: &str = "/mirrorlist?path=test/exclusion/path&ip=203.0.113.5";
const EXCLUSION_GLOBAL: &str = "/mirrorlist?path=test/exclusion/path&ip=203.0.113.5&country=global";

fn assert_hosts(body: &str, present: &[&str], absent: &[&str]) {
    for url in present {
        assert!(body.contains(url), "expected {} in:\n{}", url, body);
    }
    for url in absent {
        assert!(!body.contains(url), "did not expect {} in:\n{}", url, body);
    }
}

fn params<'a>(pairs: &[(&'a str, &'a str)]) -> HashMap<&'a str, &'a str> {
    pairs.iter().copied().collect()
}

#[test]
fn parse_exclusions_validates_and_normalizes_entries_test() {
    // `ZZ` is a well-formed code; whether it matches anything is decided
    // against the cache, not here.
    let f = parse_exclusions(&params(&[("country", "-xb,-XB,-USA,-1A,-,-ZZ")]));
    assert_eq!(f.countries, ["XB", "ZZ"]);
    assert!(f.asns.is_empty() && f.netblocks.is_empty());

    let f = parse_exclusions(&params(&[(
        "asn",
        "-64500,--64500,-0,-abc,+64500,64500,-64500,-99999999999999999999",
    )]));
    assert_eq!(f.asns, [64500]);

    let f = parse_exclusions(&params(&[(
        "netblock",
        "-192.0.2.0/24,-192.0.2.5,-2001:db8::/32,-192.0.2.0/24,-bad,192.0.2.0/24",
    )]));
    assert_eq!(
        f.netblocks
            .iter()
            .map(|net| net.to_string())
            .collect::<Vec<_>>(),
        ["192.0.2.0/24", "192.0.2.5/32", "2001:db8::/32"]
    );
}

#[test]
fn parse_exclusions_keeps_netblock_switch_semantics_test() {
    assert!(parse_exclusions(&params(&[])).use_preferred_netblock);
    for (value, expected) in [
        ("1", true),
        ("1,-192.0.2.0/24", true),
        ("-192.0.2.0/24", true),
        ("0", false),
        ("2", false),
        ("", false),
        ("foo", false),
        ("1,0,-192.0.2.0/24", false),
    ] {
        let f = parse_exclusions(&params(&[("netblock", value)]));
        assert_eq!(f.use_preferred_netblock, expected, "netblock={value:?}");
    }
}

#[test]
fn parse_exclusions_caps_entries_test() {
    let asns: Vec<String> = (0..=MAX_EXCLUSIONS)
        .map(|i| format!("-{}", 64600 + i))
        .collect();
    let joined = asns.join(",");
    let f = parse_exclusions(&params(&[("asn", &joined)]));
    assert_eq!(f.asns.len(), MAX_EXCLUSIONS);
    assert_eq!(f.asns[0], 64600);
    assert_eq!(*f.asns.last().unwrap(), 64600 + MAX_EXCLUSIONS as u32 - 1);

    // The cap is shared across the three parameters.
    let asns: Vec<String> = (0..MAX_EXCLUSIONS)
        .map(|i| format!("-{}", 64700 + i))
        .collect();
    let joined = asns.join(",");
    let f = parse_exclusions(&params(&[("country", "-XA,-XB"), ("asn", &joined)]));
    assert_eq!(f.countries.len(), 2);
    assert_eq!(f.asns.len(), MAX_EXCLUSIONS - 2);
}

#[test]
fn exclusion_country_filter_test() {
    let env = ExclusionEnv::new();

    let body = env.fetch(&format!("{EXCLUSION_GLOBAL},-XB"));
    assert!(body.contains("excluded countries = XB "), "{}", body);
    assert_hosts(&body, &[XA_URL, XC_URL], &[XB_URL, XB6_URL]);

    // Lowercase is normalized, duplicates collapse, and malformed or unknown
    // codes are ignored and not echoed.
    let body = env.fetch(&format!("{EXCLUSION_GLOBAL},-xb,-XB,-USA,-1A,-ZZ,-"));
    assert!(body.contains("excluded countries = XB "), "{}", body);
    assert!(!body.contains("USA") && !body.contains("ZZ"), "{}", body);
    assert_hosts(&body, &[XA_URL, XC_URL], &[XB_URL, XB6_URL]);
}

#[test]
fn exclusion_asn_filter_test() {
    let env = ExclusionEnv::new();

    // Host 104 is in MirrorAsnCache but not in HostAsnCache.
    let body = env.fetch(&format!("{EXCLUSION_GLOBAL}&asn=-64503"));
    assert!(body.contains("excluded asns = 64503 "), "{}", body);
    assert_hosts(&body, &[XA_URL, XB_URL, XC_URL], &[XB6_URL]);

    let body = env.fetch(&format!(
        "{EXCLUSION_GLOBAL}&asn=-64500,--64500,-0,-abc,64500,-64500"
    ));
    assert!(body.contains("excluded asns = 64500 "), "{}", body);
    assert!(!body.contains("64500,64500"), "{}", body);
    assert_hosts(&body, &[XB_URL, XC_URL, XB6_URL], &[XA_URL]);
}

#[test]
fn exclusion_netblock_filter_test() {
    let env = ExclusionEnv::new();

    let body = env.fetch(&format!("{EXCLUSION_GLOBAL}&netblock=-198.51.100.0/24"));
    assert!(
        body.contains("excluded netblocks = 198.51.100.0/24 "),
        "{}",
        body
    );
    assert_hosts(&body, &[XA_URL, XC_URL, XB6_URL], &[XB_URL]);

    // A single address matches the mirror at that address.
    let body = env.fetch(&format!("{EXCLUSION_GLOBAL}&netblock=-198.51.100.20"));
    assert!(
        body.contains("excluded netblocks = 198.51.100.20/32 "),
        "{}",
        body
    );
    assert_hosts(&body, &[XA_URL, XC_URL, XB6_URL], &[XB_URL]);

    // IPv6 mirror address.
    let body = env.fetch(&format!("{EXCLUSION_GLOBAL}&netblock=-2001:db8::/32"));
    assert!(
        body.contains("excluded netblocks = 2001:db8::/32 "),
        "{}",
        body
    );
    assert_hosts(&body, &[XA_URL, XB_URL, XC_URL], &[XB6_URL]);

    // Invalid, duplicate and non-matching entries are ignored; only matching
    // entries are echoed.
    let body = env.fetch(&format!(
        "{EXCLUSION_GLOBAL}&netblock=-not-a-netblock,-10.0.0.0/8,-198.51.100.0/24,-198.51.100.0/24"
    ));
    assert!(
        body.contains("excluded netblocks = 198.51.100.0/24 "),
        "{}",
        body
    );
    assert!(!body.contains("10.0.0.0"), "{}", body);
    assert!(!body.contains("not-a-netblock"), "{}", body);
    assert_hosts(&body, &[XA_URL, XC_URL, XB6_URL], &[XB_URL]);
}

#[test]
fn exclusion_combined_filter_test() {
    let env = ExclusionEnv::new();
    let body = env.fetch(&format!(
        "{EXCLUSION_GLOBAL},-XA&asn=-64502&netblock=-2001:db8::/32"
    ));
    assert!(body.contains("excluded countries = XA "), "{}", body);
    assert!(body.contains("excluded asns = 64502 "), "{}", body);
    assert!(
        body.contains("excluded netblocks = 2001:db8::/32 "),
        "{}",
        body
    );
    assert_hosts(&body, &[XB_URL], &[XA_URL, XC_URL, XB6_URL]);
}

#[test]
fn exclusion_cap_test() {
    let env = ExclusionEnv::new();
    // The first MAX_EXCLUSIONS entries are valid and accepted (they match no
    // mirror, so they are not echoed); the matching entry after the cap is
    // ignored.
    let mut entries: Vec<String> = (0..MAX_EXCLUSIONS)
        .map(|i| format!("-{}", 65000 + i))
        .collect();
    entries.push("-64500".to_string());
    let body = env.fetch(&format!("{EXCLUSION_GLOBAL}&asn={}", entries.join(",")));
    assert!(!body.contains("excluded asns"), "{}", body);
    assert_hosts(&body, &[XA_URL, XB_URL, XC_URL, XB6_URL], &[]);
}

#[test]
fn exclusion_netblock_switch_test() {
    let env = ExclusionEnv::new();
    let base = "/mirrorlist?path=test/exclusion/path&ip=172.16.0.1";

    // Preferred netblock lookup for client 172.16.0.1 returns host 101.
    let body = env.fetch(base);
    assert!(body.contains("Using preferred netblock"), "{}", body);
    assert_hosts(&body, &[XA_URL], &[XB_URL, XC_URL, XB6_URL]);

    let body = env.fetch(&format!("{base}&netblock=1"));
    assert!(body.contains("Using preferred netblock"), "{}", body);
    assert_hosts(&body, &[XA_URL], &[XB_URL, XC_URL, XB6_URL]);

    // 0, 2, empty and arbitrary values disable the lookup as before.
    for value in ["0", "2", "", "foo"] {
        let body = env.fetch(&format!("{base}&netblock={value}"));
        assert!(
            !body.contains("Using preferred netblock"),
            "netblock={value:?}: {}",
            body
        );
        assert!(
            !body.contains("excluded netblocks"),
            "netblock={value:?}: {}",
            body
        );
    }

    // An exclusion alone leaves the preferred netblock lookup enabled.
    let body = env.fetch(&format!("{base}&netblock=-198.51.100.0/24"));
    assert!(body.contains("Using preferred netblock"), "{}", body);
    assert!(
        body.contains("excluded netblocks = 198.51.100.0/24 "),
        "{}",
        body
    );
    assert_hosts(&body, &[XA_URL], &[XB_URL, XB6_URL]);

    // `netblock=1,-...` leaves it enabled too.
    let body = env.fetch(&format!("{base}&netblock=1,-198.51.100.0/24"));
    assert!(body.contains("Using preferred netblock"), "{}", body);

    // `netblock=0,-...` still disables it.
    let body = env.fetch(&format!("{base}&netblock=0,-198.51.100.0/24"));
    assert!(!body.contains("Using preferred netblock"), "{}", body);
    assert!(
        body.contains("excluded netblocks = 198.51.100.0/24 "),
        "{}",
        body
    );
    assert_hosts(&body, &[XA_URL, XC_URL, XB6_URL], &[XB_URL]);
}

#[test]
fn exclusion_asn_found_list_test() {
    let env = ExclusionEnv::new();
    let base = "/mirrorlist?path=test/exclusion/path&ip=10.0.0.1";

    // Client 10.0.0.1 has ASN 64500; HostAsnCache finds host 101 for it.
    let body = env.fetch(base);
    assert!(body.contains("Using ASN 64500 "), "{}", body);
    assert_hosts(&body, &[XA_URL], &[XB_URL, XC_URL, XB6_URL]);

    // Excluding that ASN removes host 101 from the ASN-found list as well.
    let body = env.fetch(&format!("{base}&asn=-64500"));
    assert!(!body.contains("Using ASN"), "{}", body);
    assert!(body.contains("excluded asns = 64500 "), "{}", body);
    assert_hosts(&body, &[XB_URL, XC_URL, XB6_URL], &[XA_URL]);
}

#[test]
fn exclusion_header_matches_excluded_client_country_test() {
    let env = ExclusionEnv::new();
    // Client in XA excludes its own country: the header must not announce a
    // country whose mirrors were all removed, and the continent list is used.
    let body = env.fetch(&format!("{EXCLUSION_PATH}&country=-XA"));
    assert!(body.contains("excluded countries = XA "), "{}", body);
    assert!(!body.contains("country = XA "), "{}", body);
    assert_hosts(&body, &[XB_URL, XB6_URL], &[XA_URL, XC_URL]);
}

#[test]
fn exclusion_requested_country_all_excluded_falls_back_test() {
    let env = ExclusionEnv::new();
    // Requesting XC while excluding XC must not produce an empty mirrorlist:
    // it falls through to the regular geoip/continent fallback.
    let body = env.fetch(&format!("{EXCLUSION_PATH}&country=XC,-XC"));
    assert!(body.contains("excluded countries = XC "), "{}", body);
    assert!(!body.contains("country = XC "), "{}", body);
    assert!(body.contains("country = XA "), "{}", body);
    assert_hosts(&body, &[XA_URL, XB_URL, XB6_URL], &[XC_URL]);
}

#[test]
fn exclusion_requested_country_partially_excluded_test() {
    let env = ExclusionEnv::new();
    // Requesting XB and excluding host 104 by ASN leaves its country peer 102.
    let body = env.fetch(&format!("{EXCLUSION_PATH}&country=XB&asn=-64503"));
    assert!(body.contains("excluded asns = 64503 "), "{}", body);
    assert!(body.contains("country = XB "), "{}", body);
    assert_hosts(&body, &[XB_URL], &[XA_URL, XC_URL, XB6_URL]);
}

#[test]
fn exclusion_metalink_test() {
    let env = ExclusionEnv::new();
    let response = env.request(
        "/metalink?repo=repo-name&arch=arch-name&ip=203.0.113.5&country=global,-XA",
        1,
    );
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-type"],
        "application/metalink+xml"
    );
    let body = Runtime::new()
        .unwrap()
        .block_on(read_response_body(response))
        .unwrap();
    assert!(
        body.contains("http://mirror-xb.example/pub/repomd.xml"),
        "{}",
        body
    );
    assert!(
        body.contains("http://mirror-xc.example/pub/repomd.xml"),
        "{}",
        body
    );
    assert!(!body.contains("http://mirror-xa.example"), "{}", body);

    // Repository redirect (alias-repo -> repo-name) with the same exclusion.
    let response = env.request(
        "/metalink?repo=alias-repo&arch=arch-name&ip=203.0.113.5&country=global,-XA",
        1,
    );
    assert_eq!(response.status(), 200);
    let body = Runtime::new()
        .unwrap()
        .block_on(read_response_body(response))
        .unwrap();
    assert!(
        body.contains("http://mirror-xb.example/pub/repomd.xml"),
        "{}",
        body
    );
    assert!(!body.contains("http://mirror-xa.example"), "{}", body);
}

#[test]
fn exclusion_redirect_test() {
    let env = ExclusionEnv::new();
    let response = env.request(
        "/mirrorlist?repo=repo-name&arch=arch-name&redirect=1&ip=203.0.113.5&country=global,-XA",
        1,
    );
    assert_eq!(response.status(), 302);
    let location = response.headers()["location"].to_str().unwrap().to_string();
    assert!(!location.contains("mirror-xa"), "{}", location);
    assert!(
        location.starts_with("http://mirror-xb.example/")
            || location.starts_with("http://mirror-xc.example/")
            || location.starts_with("http://mirror-xb6.example/"),
        "{}",
        location
    );
}
