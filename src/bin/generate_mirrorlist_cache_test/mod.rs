use super::*;
use std::error::Error;

#[test]
fn get_element_test() {
    let e: Vec<(i32, String)> = vec![
        (17, String::from("test23")),
        (17, String::from("test24")),
        (39, String::from("test7")),
    ];
    let mut element = get_element(17, &e);
    assert_eq!(2, element.len());
    assert!(element[0].contains(&String::from("test23")));
    assert!(element[1].contains(&String::from("test24")));
    assert!(!element[0].contains(&String::from("test7")));
    element = get_element(39, &e);
    assert_eq!(1, element.len());
    assert!(element[0].contains(&String::from("test7")));
    assert!(!element[0].contains(&String::from("test23")));
    element = get_element(42, &e);
    assert_eq!(0, element.len());
}

fn get_db_connection() -> Result<PgConnection, Box<dyn Error>> {
    let database_url = env::var("TEST_DATABASE_URL")?;

    Ok(PgConnection::establish(&database_url)?)
}

fn setup_db(c: &mut PgConnection, cat_id: i32) -> Result<usize, diesel::result::Error> {
    DEBUG.fetch_add(1, Ordering::SeqCst);
    use db::schema::{
        category, category_directory, directory, file_detail, host, host_category, repository, site,
    };

    let topdir = match cat_id {
        5 => String::from("test/topdir"),
        _ => String::new(),
    };

    // Clean database
    diesel::delete(repository::dsl::repository).execute(c)?;
    diesel::delete(host_category::dsl::host_category).execute(c)?;
    diesel::delete(host::dsl::host).execute(c)?;
    diesel::delete(site::dsl::site).execute(c)?;
    diesel::delete(category::dsl::category).execute(c)?;
    diesel::delete(category_directory::dsl::category_directory).execute(c)?;
    diesel::delete(directory::dsl::directory).execute(c)?;
    diesel::delete(file_detail::dsl::file_detail).execute(c)?;

    let insert1 = diesel::insert_into(repository::dsl::repository).values((
        repository::dsl::category_id.eq(cat_id),
        repository::dsl::version_id.eq(6),
        repository::dsl::arch_id.eq(8),
        repository::dsl::directory_id.eq(30001),
        repository::dsl::prefix.eq("pre".to_string()),
        repository::dsl::disabled.eq(false),
    ));
    insert1.execute(c)?;

    let insert2 = diesel::insert_into(host_category::dsl::host_category).values((
        host_category::dsl::id.eq(5193),
        host_category::dsl::host_id.eq(23),
        host_category::dsl::category_id.eq(cat_id),
        host_category::dsl::always_up2date.eq(false),
    ));
    insert2.execute(c)?;

    let insert3 = diesel::insert_into(host_category::dsl::host_category).values((
        host_category::dsl::id.eq(773),
        host_category::dsl::host_id.eq(56),
        host_category::dsl::category_id.eq(cat_id),
        host_category::dsl::always_up2date.eq(true),
    ));
    insert3.execute(c)?;

    let insert4 = diesel::insert_into(category::dsl::category).values((
        category::dsl::id.eq(cat_id),
        category::dsl::topdir_id.eq(69),
    ));
    insert4.execute(c)?;

    let insert5 = diesel::insert_into(directory::dsl::directory)
        .values((directory::dsl::id.eq(69), directory::dsl::name.eq(&topdir)));
    insert5.execute(c)?;

    let insert6 = diesel::insert_into(directory::dsl::directory).values((
        directory::dsl::id.eq(744),
        directory::dsl::name.eq(match topdir.is_empty() {
            true => "directory/repodata".to_string(),
            false => format!("{topdir}/directory/repodata"),
        }),
    ));
    insert6.execute(c)?;

    let insert7 = diesel::insert_into(file_detail::dsl::file_detail).values((
        file_detail::dsl::id.eq(72),
        file_detail::dsl::directory_id.eq(744),
        file_detail::dsl::filename.eq("repomd.xml".to_string()),
        file_detail::dsl::size.eq(177),
        file_detail::dsl::timestamp.eq(992465),
        file_detail::dsl::sha1.eq("sha1sum".to_string()),
        file_detail::dsl::sha256.eq("sha256sum".to_string()),
        file_detail::dsl::sha512.eq("sha512sum".to_string()),
    ));
    insert7.execute(c)?;

    let insert8 = diesel::insert_into(category_directory::dsl::category_directory).values((
        category_directory::dsl::category_id.eq(cat_id),
        category_directory::dsl::directory_id.eq(744),
    ));
    insert8.execute(c)?;

    let insert9 = diesel::insert_into(host::dsl::host).values((
        host::dsl::id.eq(3393),
        host::dsl::name.eq("test-host".to_string()),
        host::dsl::site_id.eq(9),
        host::dsl::user_active.eq(true),
        host::dsl::admin_active.eq(true),
        host::dsl::bandwidth_int.eq(33),
        host::dsl::country.eq("uQ".to_string()),
        host::dsl::asn_clients.eq(true),
        host::dsl::asn.eq(553),
        host::dsl::max_connections.eq(23),
        host::dsl::private.eq(false),
        host::dsl::internet2.eq(false),
        host::dsl::internet2_clients.eq(false),
    ));
    insert9.execute(c)?;

    let insert10 = diesel::insert_into(site::dsl::site).values((
        site::dsl::id.eq(9),
        site::dsl::user_active.eq(true),
        site::dsl::admin_active.eq(true),
        site::dsl::private.eq(false),
    ));
    insert10.execute(c)
}

#[test]
fn get_repositories_test() {
    let mut c = match get_db_connection() {
        Ok(c) => c,
        Err(e) => {
            println!("Database connection failed {e}");
            panic!();
        }
    };

    let r = setup_db(&mut c, 4);

    if r.is_err() {
        println!("{r:#?}");
    }
    assert!(r.is_ok());

    let r = get_repositories(&mut c);
    assert_eq!(r[0].0.as_ref().unwrap(), &"pre".to_string());
    assert_eq!(r[0].1.unwrap(), 4);
    assert_eq!(r[0].2.unwrap(), 6);
    assert_eq!(r[0].3.unwrap(), 8);
    assert_eq!(r[0].4.unwrap(), 30001);
    assert!(!r[0].5);
}

#[test]
fn get_host_categories_test() {
    let mut c = match get_db_connection() {
        Ok(c) => c,
        Err(e) => {
            println!("Database connection failed {e}");
            panic!();
        }
    };

    let r = setup_db(&mut c, 4);

    if r.is_err() {
        println!("{r:#?}");
    }
    assert!(r.is_ok());

    let hc = get_host_categories(&mut c);
    assert_eq!(hc.len(), 2);
    assert!(!hc[0].3);
    assert!(hc[1].3);
    assert!(hc[0].1.is_some());
    assert!(hc[0].2.is_some());
    assert!(hc[1].1.is_some());
    assert!(hc[1].2.is_some());
    assert_eq!(hc[0].1, Some(23));
    assert_eq!(hc[1].1, Some(56));
    assert_eq!(hc[0].2, Some(4));
    assert_eq!(hc[1].2, Some(4));
}

#[test]
fn get_mlc_test_empty_topdir() {
    let mut c = match get_db_connection() {
        Ok(c) => c,
        Err(e) => {
            println!("Database connection failed {e}");
            panic!();
        }
    };

    let r = setup_db(&mut c, 4);

    if r.is_err() {
        println!("{r:#?}");
    }
    assert!(r.is_ok());

    let hosts = get_hosts(&mut c);
    let directories = get_directories(&mut c);
    let host_category_urls = get_host_category_urls(&mut c);

    let (mlc, fdc) = get_mlc(&mut c, &hosts, &directories, &host_category_urls);

    assert_eq!(fdc.len(), 1);
    assert_eq!(fdc[0].directory(), "directory/repodata".to_string());
    assert_eq!(fdc[0].FileDetailsCacheFiles.len(), 1);
    let fdcf = &fdc[0].FileDetailsCacheFiles[0];
    assert_eq!(fdcf.filename.clone().unwrap(), "repomd.xml".to_string());
    let fdcfd = fdcf.FileDetails.clone();
    assert_eq!(fdcfd.len(), 1);
    assert_eq!(fdcfd[0].Size(), 177);

    assert_eq!(mlc.len(), 1);
    assert_eq!(mlc[0].Subpath(), "directory/repodata".to_string());
    assert_eq!(mlc[0].directory(), "directory/repodata".to_string());
    assert_eq!(mlc[0].Global[0], 56);
    assert_eq!(mlc[0].ByCountry[0].key.clone().unwrap(), "UQ");
    assert_eq!(mlc[0].ByCountry[0].value[0], 56);
}

#[test]
fn get_mlc_test_non_empty_topdir() {
    let mut c = match get_db_connection() {
        Ok(c) => c,
        Err(e) => {
            println!("Database connection failed {e}");
            panic!();
        }
    };

    let r = setup_db(&mut c, 5);

    if r.is_err() {
        println!("{r:#?}");
    }
    assert!(r.is_ok());

    let hosts = get_hosts(&mut c);
    let directories = get_directories(&mut c);
    let host_category_urls = get_host_category_urls(&mut c);

    let (mlc, fdc) = get_mlc(&mut c, &hosts, &directories, &host_category_urls);

    assert_eq!(fdc.len(), 1);
    assert_eq!(
        fdc[0].directory(),
        "test/topdir/directory/repodata".to_string()
    );
    assert_eq!(fdc[0].FileDetailsCacheFiles.len(), 1);
    let fdcf = &fdc[0].FileDetailsCacheFiles[0];
    assert_eq!(fdcf.filename.clone().unwrap(), "repomd.xml".to_string());
    let fdcfd = fdcf.FileDetails.clone();
    assert_eq!(fdcfd.len(), 1);
    assert_eq!(fdcfd[0].Size(), 177);

    assert_eq!(mlc.len(), 1);
    assert_eq!(
        mlc[0].directory(),
        "test/topdir/directory/repodata".to_string()
    );
    assert_eq!(mlc[0].Subpath(), "directory/repodata".to_string());
    assert_eq!(mlc[0].Global[0], 56);
    assert_eq!(mlc[0].ByCountry[0].key.clone().unwrap(), "UQ");
    assert_eq!(mlc[0].ByCountry[0].value[0], 56);
}

#[test]
fn add_directory_aliases_test() {
    let dir = |id: i32, name: &str| db::models::Directory {
        id,
        name: name.to_string(),
    };
    let entry = |name: &str, subpath: &str, host: i64| {
        let mut ml = MirrorListCacheType::new();
        ml.set_directory(name.to_string());
        ml.set_Subpath(subpath.to_string());
        ml.Global = vec![host];
        ml
    };
    let details = |name: &str| {
        let mut fd = FileDetailsCacheDirectoryType::new();
        fd.set_directory(name.to_string());
        fd
    };

    let directories = vec![
        dir(1, "pub/epel"),
        dir(2, "pub/epel/10.3"),
        dir(3, "pub/epel/10.3/Everything"),
        dir(4, "pub/epel/10.3/Everything/repodata"),
        dir(5, "pub/epel/10.33"),
        dir(6, "pub/epel/10/Everything"),
    ];
    let mut mlc = vec![
        entry("pub/epel", "", 1),
        entry("pub/epel/10.3", "10.3", 2),
        entry("pub/epel/10.3/Everything", "10.3/Everything", 3),
        entry(
            "pub/epel/10.3/Everything/repodata",
            "10.3/Everything/repodata",
            4,
        ),
        // The name starts with the name of the target but is not below it.
        entry("pub/epel/10.33", "10.33", 5),
        // A directory from the time before pub/epel/10 was a symbolic link.
        entry("pub/epel/10/Everything", "10/Everything", 6),
    ];
    let mut fdcdc = vec![details("pub/epel/10.3/Everything/repodata")];

    let aliases = vec![
        ("pub/epel/10".to_string(), 2),
        ("pub/epel/10z".to_string(), 2),
        // The directory of this alias does not exist.
        ("pub/epel/gone".to_string(), 99),
    ];

    add_directory_aliases(&aliases, &directories, &mut mlc, &mut fdcdc);

    let find = |name: &str| -> Vec<&MirrorListCacheType> {
        mlc.iter().filter(|m| m.directory() == name).collect()
    };

    // 6 original entries, 3 new for 10z, 2 new and 1 replaced for 10.
    assert_eq!(mlc.len(), 11);

    for alias in ["pub/epel/10z", "pub/epel/10"] {
        let top = find(alias);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].Subpath(), "10.3");
        assert_eq!(top[0].Global, vec![2]);

        let everything = find(&format!("{alias}/Everything"));
        assert_eq!(everything.len(), 1);
        assert_eq!(everything[0].Subpath(), "10.3/Everything");
        assert_eq!(everything[0].Global, vec![3]);

        let repodata = find(&format!("{alias}/Everything/repodata"));
        assert_eq!(repodata.len(), 1);
        assert_eq!(repodata[0].Subpath(), "10.3/Everything/repodata");
        assert_eq!(repodata[0].Global, vec![4]);
    }

    // The original entries are unchanged.
    assert_eq!(find("pub/epel/10.3/Everything")[0].Global, vec![3]);
    assert_eq!(find("pub/epel/10.33").len(), 1);
    assert!(find("pub/epel/10z3").is_empty());
    assert!(find("pub/epel/gone").is_empty());

    let mut fd_names: Vec<&str> = fdcdc.iter().map(|f| f.directory()).collect();
    fd_names.sort();
    assert_eq!(
        fd_names,
        vec![
            "pub/epel/10.3/Everything/repodata",
            "pub/epel/10/Everything/repodata",
            "pub/epel/10z/Everything/repodata",
        ]
    );
}

#[test]
fn get_directory_aliases_test() {
    let mut c = match get_db_connection() {
        Ok(c) => c,
        Err(e) => {
            println!("Database connection failed {e}");
            panic!();
        }
    };

    use db::schema::{directory, directory_alias};

    assert!(diesel::delete(directory::dsl::directory)
        .execute(&mut c)
        .is_ok());
    assert!(diesel::delete(directory_alias::dsl::directory_alias)
        .execute(&mut c)
        .is_ok());
    assert!(get_directory_aliases(&mut c).is_empty());

    assert!(diesel::insert_into(directory::dsl::directory)
        .values(vec![
            (
                directory::dsl::id.eq(2),
                directory::dsl::name.eq("pub/epel/10.3"),
            ),
            (
                directory::dsl::id.eq(3),
                directory::dsl::name.eq("pub/epel/10.4"),
            ),
        ])
        .execute(&mut c)
        .is_ok());
    assert!(diesel::insert_into(directory_alias::dsl::directory_alias)
        .values(vec![
            (
                directory_alias::dsl::name.eq("pub/epel/10z"),
                directory_alias::dsl::directory_id.eq(2),
            ),
            (
                directory_alias::dsl::name.eq("pub/epel/10s"),
                directory_alias::dsl::directory_id.eq(3),
            ),
        ])
        .execute(&mut c)
        .is_ok());
    assert_eq!(
        get_directory_aliases(&mut c),
        vec![
            ("pub/epel/10s".to_string(), 3),
            ("pub/epel/10z".to_string(), 2)
        ]
    );

    // A database which has not been migrated has no table directory_alias.
    assert!(
        diesel::sql_query("ALTER TABLE directory_alias RENAME TO directory_alias_renamed")
            .execute(&mut c)
            .is_ok()
    );
    let aliases = get_directory_aliases(&mut c);
    assert!(
        diesel::sql_query("ALTER TABLE directory_alias_renamed RENAME TO directory_alias")
            .execute(&mut c)
            .is_ok()
    );
    assert!(aliases.is_empty());

    assert!(diesel::delete(directory::dsl::directory)
        .execute(&mut c)
        .is_ok());
    assert!(get_directory_aliases(&mut c).is_empty());
}

#[allow(clippy::too_many_arguments)]
fn host(
    id: i32,
    name: &str,
    site_active: bool,
    user_active: bool,
    admin_active: bool,
    site_admin_active: bool,
    country: &str,
    asn_clients: bool,
    asn: Option<i32>,
) -> Host {
    (
        id,
        site_active,
        user_active,
        admin_active,
        100,
        Some(country.to_string()),
        asn_clients,
        asn,
        10,
        site_admin_active,
        false,
        false,
        false,
        false,
        name.to_string(),
    )
}

#[test]
fn get_mac_includes_mirrors_regardless_of_asn_clients_test() {
    let hosts = vec![
        // Host 101 did not opt into ASN clients, but its ASN is still an
        // attribute of the mirror itself.
        host(
            101,
            "192.0.2.10",
            true,
            true,
            true,
            true,
            "XA",
            false,
            Some(64500),
        ),
        host(
            102,
            "198.51.100.20",
            true,
            true,
            true,
            true,
            "XB",
            true,
            Some(64501),
        ),
        host(
            103,
            "203.0.113.30",
            true,
            true,
            true,
            true,
            "XC",
            false,
            None,
        ),
        host(
            104,
            "192.0.2.40",
            true,
            true,
            false,
            true,
            "XB",
            false,
            Some(64502),
        ),
    ];
    let mac = get_mac(&hosts);
    assert_eq!(mac.len(), 2);
    assert_eq!(mac[0].key(), 64500);
    assert_eq!(mac[0].value, vec![101]);
    assert_eq!(mac[1].key(), 64501);
    assert_eq!(mac[1].value, vec![102]);
}

#[test]
fn get_madc_resolves_mirror_addresses_test() {
    let hosts = vec![
        host(
            101,
            "192.0.2.10",
            true,
            true,
            true,
            true,
            "XA",
            false,
            Some(64500),
        ),
        host(
            102,
            "2001:db8::40",
            true,
            true,
            true,
            true,
            "XB",
            false,
            Some(64501),
        ),
        // Unparseable name: skipped without failing the generation.
        host(
            103,
            "300.300.300.300/24",
            true,
            true,
            true,
            true,
            "XC",
            false,
            Some(64502),
        ),
        host(
            104,
            "192.0.2.40",
            true,
            true,
            false,
            true,
            "XB",
            false,
            Some(64503),
        ),
    ];
    let madc = get_madc(&hosts);
    let entries: Vec<(String, Vec<i64>)> = madc
        .iter()
        .map(|entry| (entry.key().to_string(), entry.value.clone()))
        .collect();
    assert_eq!(entries.len(), 2);
    assert!(entries.contains(&("192.0.2.10/32".to_string(), vec![101])));
    assert!(entries.contains(&("2001:db8::40/128".to_string(), vec![102])));
}
