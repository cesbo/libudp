//! Interface resolution by name or IPv4 address.

use std::{
    borrow::Cow,
    ffi::{
        CStr,
        CString,
    },
    io,
    net::Ipv4Addr,
};

/// Resolve an interface, given by name or by its IPv4 address, to its kernel
/// interface index.
pub fn interface_index(iface: &str) -> io::Result<u32> {
    let name = interface_name(iface)?;
    let cname = CString::new(&*name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    // SAFETY: cname is a valid NUL-terminated C string for the duration of the
    // call; if_nametoindex only reads it.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("interface not found: {name}"),
        ));
    }
    Ok(idx)
}

/// RAII guard that frees a `getifaddrs`.
struct IfAddrs(*mut libc::ifaddrs);

impl Drop for IfAddrs {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

/// Resolve an interface to its IPv4 address: a name gives the first address of
/// the interface, an IPv4 address gives itself when it is assigned to this host.
pub fn interface_ipv4(iface: &str) -> io::Result<Ipv4Addr> {
    if let Ok(ip) = iface.parse::<Ipv4Addr>() {
        return find_ipv4(|_, addr| addr == ip)?
            .map(|_| ip)
            .ok_or_else(|| address_not_found(ip));
    }

    find_ipv4(|name, _| name == iface.as_bytes())?
        .map(|(_, addr)| addr)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("interface has no IPv4 address: {iface}"),
            )
        })
}

/// The name of the interface holding `iface` when that is an IPv4 address,
/// anything else is taken as the name itself.
pub(crate) fn interface_name(iface: &str) -> io::Result<Cow<'_, str>> {
    let Ok(ip) = iface.parse::<Ipv4Addr>() else {
        return Ok(Cow::Borrowed(iface));
    };

    let (mut name, _) = find_ipv4(|_, addr| addr == ip)?.ok_or_else(|| address_not_found(ip))?;
    // getifaddrs reports the address label (eth0:1), not a device name
    if let Some(colon) = name.find(':') {
        name.truncate(colon);
    }
    Ok(Cow::Owned(name))
}

fn address_not_found(ip: Ipv4Addr) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        format!("no interface with IPv4 address: {ip}"),
    )
}

/// The first interface address, in `getifaddrs` order, accepted by `matches`.
fn find_ipv4(matches: impl Fn(&[u8], Ipv4Addr) -> bool) -> io::Result<Option<(String, Ipv4Addr)>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();

    let rc = unsafe { libc::getifaddrs(&mut head) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // Take ownership so the list is freed on every return path below.
    let _guard = IfAddrs(head);

    let mut cur = head;
    while !cur.is_null() {
        let node = unsafe { &*cur };
        cur = node.ifa_next;

        if node.ifa_name.is_null() || node.ifa_addr.is_null() {
            continue;
        }

        let family = unsafe { (*node.ifa_addr).sa_family };
        if i32::from(family) != libc::AF_INET {
            continue;
        }

        let sin = node.ifa_addr as *const libc::sockaddr_in;
        let addr = Ipv4Addr::from(u32::from_be(unsafe { (*sin).sin_addr.s_addr }));

        let name = unsafe { CStr::from_ptr(node.ifa_name) };
        if matches(name.to_bytes(), addr) {
            return Ok(Some((name.to_string_lossy().into_owned(), addr)));
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_index_lo() {
        // On Linux the loopback interface is always index 1.
        assert_eq!(interface_index("lo").unwrap(), 1);
    }

    #[test]
    fn interface_index_missing() {
        let err = interface_index("definitely-no-such-iface-zzz").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn interface_index_interior_nul() {
        let err = interface_index("lo\0bad").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn interface_ipv4_lo() {
        assert_eq!(interface_ipv4("lo").unwrap(), Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn interface_ipv4_missing() {
        let err = interface_ipv4("definitely-no-such-iface-zzz").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    // 192.0.2.0/24 is reserved for documentation, never assigned to a host
    const FOREIGN_IP: &str = "192.0.2.1";

    #[test]
    fn address_resolves_to_its_interface() {
        assert_eq!(interface_index("127.0.0.1").unwrap(), 1);
        assert_eq!(interface_ipv4("127.0.0.1").unwrap(), Ipv4Addr::LOCALHOST);
        assert_eq!(interface_name("127.0.0.1").unwrap(), "lo");
    }

    #[test]
    fn foreign_address_is_not_found() {
        for err in [
            interface_index(FOREIGN_IP).unwrap_err(),
            interface_ipv4(FOREIGN_IP).unwrap_err(),
            interface_name(FOREIGN_IP).unwrap_err(),
        ] {
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
        }
    }
}
