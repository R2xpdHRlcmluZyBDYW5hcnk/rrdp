#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <net/if.h>
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
int main(int argc, char **argv) {
    assert(argc==2);
    struct bpf_object *obj=bpf_object__open_file("/run/tcx.o", NULL);
    assert(obj && !bpf_object__load(obj));
    struct bpf_program *p=bpf_object__find_program_by_name(obj,"observe");
    struct bpf_link *link=bpf_program__attach_tcx(p,if_nametoindex("rf-a"),NULL);
    assert(link);
    assert(!system(argv[1]));
    int fd=bpf_object__find_map_fd_by_name(obj,"seen");
    int cpus=0;
    for (unsigned int k=0;k<1024;k++) {
        __u64 value=0;
        assert(!bpf_map_lookup_elem(fd,&k,&value));
        if (value) {
            printf("TCX CPU%u: %llu packets\n",k,value);
            assert(value == 1024);
            cpus++;
        }
    }
    assert(cpus==1);
    bpf_link__destroy(link);
    bpf_object__close(obj);
}
