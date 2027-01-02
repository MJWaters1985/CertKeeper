/// Shell functions, shared by the discovery and deploy scripts, that decide how far a path on a host
/// can be trusted. CertKeeper usually works as root there, so a file or folder that another user can
/// change must not steer what it runs, or where it writes.
enum PathSafety {
    /// ck_resolve PATH — walks PATH one component at a time, following symbolic links, and sets
    ///   CK_PHYS     the path without links (the file itself needn't exist)
    ///   CK_TRUSTED  1 when only root and the login user can change any part of it, otherwise 0
    /// Links in trusted folders (certbot's live/, say) are followed. A link in a folder that someone
    /// else can write to could have been put there to redirect CertKeeper: that returns 1.
    static let shell = #"""
    CK_UID=$(id -u)

    # Can anyone but root and the login user add, remove or replace entries in this folder?
    # (A "+" marks an ACL, which may grant more than the mode shows.)
    ck_others_write() {
      set -- $(ls -ldn "$1" 2>/dev/null)
      case "${3:-none}" in 0|"$CK_UID") ;; *) return 0 ;; esac
      case "$1" in
        ??????????+*) return 0 ;;
        ?????????[tT]*) CK_STICKY=1; return 1 ;;
        ????????w*) return 0 ;;
        ?????w*) [ "$4" = 0 ] || return 0 ;;
      esac
      return 1
    }

    ck_resolve() {
      CK_PHYS=""; CK_TRUSTED=1; CK_STICKY=0; ck_hops=0
      case "$1" in /*) ck_rest=$1 ;; *) ck_rest="$(pwd -P)/$1" ;; esac
      while [ -n "$ck_rest" ]; do
        ck_part=${ck_rest%%/*}
        case "$ck_rest" in */*) ck_rest=${ck_rest#*/} ;; *) ck_rest="" ;; esac
        case "$ck_part" in
          ''|.) continue ;;
          ..) CK_PHYS=${CK_PHYS%/*}; continue ;;
        esac
        if [ -L "$CK_PHYS/$ck_part" ]; then
          [ "$CK_TRUSTED" = 1 ] || return 1
          if [ "$CK_STICKY" = 1 ]; then  # e.g. /tmp, where anyone can add a link
            ck_owner=$(ls -ldn "$CK_PHYS/$ck_part" 2>/dev/null | awk '{ print $3; exit }')
            case "${ck_owner:-none}" in 0|"$CK_UID") ;; *) return 1 ;; esac
          fi
          ck_hops=$((ck_hops + 1)); [ "$ck_hops" -le 40 ] || return 1
          ck_link=$(readlink "$CK_PHYS/$ck_part") || return 1
          case "$ck_link" in /*) CK_PHYS=""; CK_STICKY=0 ;; esac
          ck_rest="$ck_link/$ck_rest"
          continue
        fi
        CK_PHYS="$CK_PHYS/$ck_part"
        if [ -d "$CK_PHYS" ]; then
          CK_STICKY=0
          if ck_others_write "$CK_PHYS"; then CK_TRUSTED=0; fi
        elif [ "$CK_STICKY" = 1 ]; then
          CK_TRUSTED=0
        fi
      done
      CK_PHYS=${CK_PHYS:-/}
      return 0
    }

    # True when nobody but root and the login user can change PATH or swap it for something else.
    ck_trusted() {
      # (A shared folder like /tmp isn't: anyone can add to it.)
      ck_resolve "$1" && [ "$CK_TRUSTED" = 1 ] && [ "$CK_STICKY" = 0 ] || return 1
      [ ! -e "$CK_PHYS" ] || ! ck_others_write "$CK_PHYS"
    }

    # Is /proc/PID ($1) really an nginx run by root or the login user? Any process can choose its title,
    # so this asks the kernel: real and effective user, program file, and not inside a container (whose
    # paths mean something else here).
    ck_real_nginx() {
      case "$(awk '/^Uid:/ { print $2 ":" $3; exit }' "$1/status" 2>/dev/null)" in
        0:0|"$CK_UID:$CK_UID") ;;
        *) return 1 ;;
      esac
      ck_exe=$(readlink "$1/exe" 2>/dev/null)  # empty when the login user may not look
      case "${ck_exe##*/}" in ''|*nginx*|*openresty*) ;; *) return 1 ;; esac
      ck_ns=$(readlink "$1/ns/pid" 2>/dev/null)
      [ -z "$ck_ns" ] || [ "$ck_ns" = "$(readlink /proc/self/ns/pid 2>/dev/null)" ]
    }
    """#
}
