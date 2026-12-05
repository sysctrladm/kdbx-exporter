# Third-party components

The native application uses the `keepass` crate from https://github.com/sseemayer/keepass-rs (MIT), plus Rust serialization, XML, encoding, CSV, ZIP, hashing and date libraries listed in Cargo.toml. The build collects resolved crate versions and available license notices in Contents/Resources/Third-party notices. Review these notices and the resolved Cargo.lock before publishing. Dependencies retain their respective licenses. The application itself uses the MIT license.

Python and PyKeePass are used exclusively on the CI build host for packaging and synthetic reference parity testing. No PyKeePass or Python code or runtime is included in the distributed application. PyKeePass is GPL-3.0; its upstream license applies to that separate test dependency.
