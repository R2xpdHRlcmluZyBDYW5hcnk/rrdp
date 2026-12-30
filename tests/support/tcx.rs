//! Standalone test driver linked to the same system libbpf as the daemon.
use std::{
    ffi::{c_char, c_int, c_void, CString},
    process::Command,
};

#[link(name = "bpf")]
extern "C" {
    fn bpf_object__open_file(path: *const c_char, opts: *const c_void) -> *mut c_void;
    fn bpf_object__load(obj: *mut c_void) -> c_int;
    fn bpf_object__find_program_by_name(obj: *mut c_void, name: *const c_char) -> *mut c_void;
    fn bpf_program__attach_tcx(prog: *mut c_void, index: c_int, opts: *const c_void)
        -> *mut c_void;
    fn bpf_object__find_map_fd_by_name(obj: *mut c_void, name: *const c_char) -> c_int;
    fn bpf_map_lookup_elem(fd: c_int, key: *const u32, value: *mut u64) -> c_int;
    fn bpf_link__destroy(link: *mut c_void) -> c_int;
    fn bpf_object__close(obj: *mut c_void);
    fn if_nametoindex(name: *const c_char) -> u32;
}
fn main() {
    let path = CString::new(std::env::args().nth(1).unwrap()).unwrap();
    unsafe {
        let obj = bpf_object__open_file(path.as_ptr(), std::ptr::null());
        assert!(!obj.is_null());
        assert_eq!(bpf_object__load(obj), 0);
        let prog = bpf_object__find_program_by_name(obj, c"observe".as_ptr());
        assert!(!prog.is_null());
        let link = bpf_program__attach_tcx(
            prog,
            if_nametoindex(c"rf-a".as_ptr()) as i32,
            std::ptr::null(),
        );
        assert!(!link.is_null());
        assert!(Command::new("python3")
            .arg("tests/udp.py")
            .status()
            .unwrap()
            .success());
        let fd = bpf_object__find_map_fd_by_name(obj, c"seen".as_ptr());
        let mut cpus = 0;
        for key in 0..1024 {
            let mut value = 0;
            assert_eq!(bpf_map_lookup_elem(fd, &key, &mut value), 0);
            if value != 0 {
                println!("TCX CPU{key} observed {value} packets");
                assert_eq!(value, 1024);
                cpus += 1;
            }
        }
        assert_eq!(cpus, 1);
        assert_eq!(bpf_link__destroy(link), 0);
        bpf_object__close(obj);
    }
}
