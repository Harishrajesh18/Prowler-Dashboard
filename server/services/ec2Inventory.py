#!/usr/bin/env python3
"""Read-only AWS EC2 inventory enrichment script for Shellkode Security Audit.

Reads JSON input from stdin containing target regions, resource IDs extracted from
Prowler EC2 findings, and optional STS AssumeRole parameters. Uses only read-only
Describe* calls via boto3 paginators and writes structured JSON to stdout.

Credentials are read strictly from environment variables (or STS AssumeRole in memory)
and are never printed to stdout, stderr, or the returned JSON.
"""

from __future__ import annotations

import json
import sys
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

BOTO_CONFIG = Config(
    retries={"total_max_attempts": 2, "mode": "adaptive"},
    connect_timeout=5,
    read_timeout=15,
    max_pool_connections=10,
)


def _get_name_tag(tags: list[dict[str, Any]] | None) -> str:
    for tag in tags or []:
        if tag.get("Key") == "Name":
            val = str(tag.get("Value") or "").strip()
            if val:
                return val
    return ""


def _create_base_session(payload: dict[str, Any]) -> boto3.Session:
    role_arn = str(payload.get("role_arn") or "").strip()
    if not role_arn:
        return boto3.Session()

    external_id = str(payload.get("external_id") or "").strip()
    session_name = str(payload.get("role_session_name") or "ProwlerAuditSession").strip()
    sts_client = boto3.client("sts", config=BOTO_CONFIG)
    assume_kwargs: dict[str, Any] = {
        "RoleArn": role_arn,
        "RoleSessionName": session_name,
    }
    if external_id:
        assume_kwargs["ExternalId"] = external_id
    resp = sts_client.assume_role(**assume_kwargs)
    creds = resp["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def _is_not_found_error(err: ClientError) -> bool:
    code = str(err.response.get("Error", {}).get("Code", ""))
    return "NotFound" in code or "Invalid" in code and "Permission" not in code


def _chunked(items: list[str], size: int = 100) -> list[list[str]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def _inspect_region(session: boto3.Session, region_req: dict[str, Any]) -> dict[str, Any]:
    region = str(region_req.get("region") or "").strip()
    ec2 = session.client("ec2", region_name=region, config=BOTO_CONFIG)

    wanted_instances = sorted(set(region_req.get("instanceIds") or []))
    wanted_volumes = sorted(set(region_req.get("volumeIds") or []))
    wanted_sgs = sorted(set(region_req.get("sgIds") or []))
    wanted_enis = sorted(set(region_req.get("eniIds") or []))
    wanted_eips = sorted(set(region_req.get("eips") or []))
    wanted_snaps = sorted(set(region_req.get("snapshotIds") or []))
    wanted_amis = sorted(set(region_req.get("amiIds") or []))

    instances: dict[str, dict[str, Any]] = {}
    volumes: dict[str, dict[str, Any]] = {}
    security_groups: dict[str, dict[str, Any]] = {}
    network_interfaces: dict[str, dict[str, Any]] = {}
    elastic_ips: dict[str, dict[str, Any]] = {}
    snapshots: dict[str, dict[str, Any]] = {}
    amis: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    # Reverse lookups populated from DescribeInstances (complete view of the region)
    vol_to_instances: dict[str, set[str]] = {}
    sg_to_instances: dict[str, set[str]] = {}
    eni_to_instances: dict[str, set[str]] = {}
    eip_to_instances: dict[str, set[str]] = {}
    ami_to_instances: dict[str, set[str]] = {}

    describe_instances_ok = False
    try:
        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate():
            for res in page.get("Reservations", []):
                for inst in res.get("Instances", []):
                    iid = str(inst.get("InstanceId") or "").strip()
                    if not iid:
                        continue
                    name = _get_name_tag(inst.get("Tags"))
                    inst_vols: set[str] = set()
                    inst_sgs: set[str] = set()
                    inst_enis: set[str] = set()
                    inst_eips: set[str] = set()
                    ami_id = str(inst.get("ImageId") or "").strip()

                    for bdm in inst.get("BlockDeviceMappings") or []:
                        vid = str((bdm.get("Ebs") or {}).get("VolumeId") or "").strip()
                        if vid:
                            inst_vols.add(vid)
                            vol_to_instances.setdefault(vid, set()).add(iid)

                    for sg in inst.get("SecurityGroups") or []:
                        sgid = str(sg.get("GroupId") or "").strip()
                        if sgid:
                            inst_sgs.add(sgid)
                            sg_to_instances.setdefault(sgid, set()).add(iid)

                    for ni in inst.get("NetworkInterfaces") or []:
                        nid = str(ni.get("NetworkInterfaceId") or "").strip()
                        if nid:
                            inst_enis.add(nid)
                            eni_to_instances.setdefault(nid, set()).add(iid)
                        for nsg in ni.get("Groups") or []:
                            sgid = str(nsg.get("GroupId") or "").strip()
                            if sgid:
                                inst_sgs.add(sgid)
                                sg_to_instances.setdefault(sgid, set()).add(iid)
                        assoc = ni.get("Association") or {}
                        pub_ip = str(assoc.get("PublicIp") or "").strip()
                        if pub_ip:
                            inst_eips.add(pub_ip)
                            eip_to_instances.setdefault(pub_ip, set()).add(iid)

                    pub_ip_top = str(inst.get("PublicIpAddress") or "").strip()
                    if pub_ip_top:
                        inst_eips.add(pub_ip_top)
                        eip_to_instances.setdefault(pub_ip_top, set()).add(iid)

                    if ami_id:
                        ami_to_instances.setdefault(ami_id, set()).add(iid)

                    instances[iid] = {
                        "instanceId": iid,
                        "region": region,
                        "name": name,
                        "hasNameTag": bool(name),
                        "state": str((inst.get("State") or {}).get("Name") or ""),
                        "lookupStatus": "OK",
                        "volumes": sorted(inst_vols),
                        "securityGroups": sorted(inst_sgs),
                        "networkInterfaces": sorted(inst_enis),
                        "elasticIps": sorted(inst_eips),
                        "amiId": ami_id,
                    }
        describe_instances_ok = True
    except (ClientError, BotoCoreError) as exc:
        code = exc.response.get("Error", {}).get("Code", "Error") if isinstance(exc, ClientError) else type(exc).__name__
        errors.append(f"DescribeInstances({region}): {code}")

    # Ensure every instance ID referenced by findings is present in the map
    for iid in wanted_instances:
        if iid not in instances:
            instances[iid] = {
                "instanceId": iid,
                "region": region,
                "name": "",
                "hasNameTag": False,
                "state": "",
                "lookupStatus": "UNABLE_TO_FETCH",
                "volumes": [],
                "securityGroups": [],
                "networkInterfaces": [],
                "elasticIps": [],
                "amiId": "",
            }

    # --- EBS Volumes ---
    vol_id_to_known: dict[str, set[str]] = {k: set(v) for k, v in vol_to_instances.items()}
    if wanted_volumes:
        vol_describe_ok: dict[str, bool] = {}
        try:
            for batch in _chunked(wanted_volumes):
                try:
                    resp = ec2.describe_volumes(VolumeIds=batch)
                    for vol in resp.get("Volumes", []):
                        vid = str(vol.get("VolumeId") or "").strip()
                        if not vid:
                            continue
                        vol_describe_ok[vid] = True
                        for att in vol.get("Attachments") or []:
                            iid = str(att.get("InstanceId") or "").strip()
                            if iid:
                                vol_id_to_known.setdefault(vid, set()).add(iid)
                                vol_to_instances.setdefault(vid, set()).add(iid)
                                if iid in instances and vid not in instances[iid]["volumes"]:
                                    instances[iid]["volumes"].append(vid)
                except ClientError as exc:
                    if _is_not_found_error(exc) and len(batch) > 1:
                        for vid in batch:
                            try:
                                resp = ec2.describe_volumes(VolumeIds=[vid])
                                for vol in resp.get("Volumes", []):
                                    found_vid = str(vol.get("VolumeId") or "").strip()
                                    if not found_vid:
                                        continue
                                    vol_describe_ok[found_vid] = True
                                    for att in vol.get("Attachments") or []:
                                        iid = str(att.get("InstanceId") or "").strip()
                                        if iid:
                                            vol_id_to_known.setdefault(found_vid, set()).add(iid)
                                            vol_to_instances.setdefault(found_vid, set()).add(iid)
                                            if iid in instances and found_vid not in instances[iid]["volumes"]:
                                                instances[iid]["volumes"].append(found_vid)
                            except (ClientError, BotoCoreError):
                                vol_describe_ok[vid] = False
                    else:
                        code = exc.response.get("Error", {}).get("Code", "Error")
                        errors.append(f"DescribeVolumes({region}): {code}")
                        for vid in batch:
                            vol_describe_ok[vid] = False
        except BotoCoreError as exc:
            errors.append(f"DescribeVolumes({region}): {type(exc).__name__}")

        for vid in wanted_volumes:
            attached = sorted(vol_id_to_known.get(vid) or [])
            if attached:
                volumes[vid] = {"status": "ASSOCIATED", "instanceIds": attached}
            elif vol_describe_ok.get(vid) is True:
                volumes[vid] = {"status": "UNASSOCIATED", "instanceIds": []}
            else:
                volumes[vid] = {"status": "UNABLE_TO_FETCH", "instanceIds": []}

    # --- Security Groups ---
    if wanted_sgs:
        sg_describe_ok: dict[str, bool] = {}
        try:
            # Query ENIs referencing any wanted SG (captures ENI/instance attachments accurately)
            for batch in _chunked(wanted_sgs):
                try:
                    resp = ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": batch}])
                    for ni in resp.get("NetworkInterfaces", []):
                        nid = str(ni.get("NetworkInterfaceId") or "").strip()
                        att = ni.get("Attachment") or {}
                        iid = str(att.get("InstanceId") or "").strip()
                        if nid and iid:
                            eni_to_instances.setdefault(nid, set()).add(iid)
                        for nsg in ni.get("Groups") or []:
                            sgid = str(nsg.get("GroupId") or "").strip()
                            if sgid:
                                sg_describe_ok[sgid] = True
                                if iid:
                                    sg_to_instances.setdefault(sgid, set()).add(iid)
                                    if iid in instances and sgid not in instances[iid]["securityGroups"]:
                                        instances[iid]["securityGroups"].append(sgid)
                except ClientError as exc:
                    code = exc.response.get("Error", {}).get("Code", "Error")
                    errors.append(f"DescribeNetworkInterfaces(sg,{region}): {code}")
                except BotoCoreError as exc:
                    errors.append(f"DescribeNetworkInterfaces(sg,{region}): {type(exc).__name__}")

            # Verify remaining SGs actually exist (vs deleted / permission denied)
            missing_sgs = [sgid for sgid in wanted_sgs if sgid not in sg_to_instances]
            for batch in _chunked(missing_sgs):
                try:
                    resp = ec2.describe_security_groups(GroupIds=batch)
                    for sg in resp.get("SecurityGroups", []):
                        sgid = str(sg.get("GroupId") or "").strip()
                        if sgid:
                            sg_describe_ok[sgid] = True
                except ClientError as exc:
                    if _is_not_found_error(exc) and len(batch) > 1:
                        for sgid in batch:
                            try:
                                resp = ec2.describe_security_groups(GroupIds=[sgid])
                                for sg in resp.get("SecurityGroups", []):
                                    found_sg = str(sg.get("GroupId") or "").strip()
                                    if found_sg:
                                        sg_describe_ok[found_sg] = True
                            except (ClientError, BotoCoreError):
                                sg_describe_ok[sgid] = False
                    else:
                        code = exc.response.get("Error", {}).get("Code", "Error")
                        errors.append(f"DescribeSecurityGroups({region}): {code}")
                        for sgid in batch:
                            sg_describe_ok[sgid] = False
        except BotoCoreError as exc:
            errors.append(f"DescribeSecurityGroups({region}): {type(exc).__name__}")

        for sgid in wanted_sgs:
            attached = sorted(sg_to_instances.get(sgid) or [])
            if attached:
                security_groups[sgid] = {"status": "ASSOCIATED", "instanceIds": attached}
            elif sg_describe_ok.get(sgid) is True and describe_instances_ok:
                security_groups[sgid] = {"status": "UNASSOCIATED", "instanceIds": []}
            else:
                security_groups[sgid] = {"status": "UNABLE_TO_FETCH", "instanceIds": []}

    # --- Network Interfaces ---
    if wanted_enis:
        eni_describe_ok: dict[str, bool] = {}
        try:
            for batch in _chunked(wanted_enis):
                try:
                    resp = ec2.describe_network_interfaces(NetworkInterfaceIds=batch)
                    for ni in resp.get("NetworkInterfaces", []):
                        nid = str(ni.get("NetworkInterfaceId") or "").strip()
                        if not nid:
                            continue
                        eni_describe_ok[nid] = True
                        iid = str((ni.get("Attachment") or {}).get("InstanceId") or "").strip()
                        if iid:
                            eni_to_instances.setdefault(nid, set()).add(iid)
                except ClientError as exc:
                    if _is_not_found_error(exc) and len(batch) > 1:
                        for nid in batch:
                            try:
                                resp = ec2.describe_network_interfaces(NetworkInterfaceIds=[nid])
                                for ni in resp.get("NetworkInterfaces", []):
                                    found_nid = str(ni.get("NetworkInterfaceId") or "").strip()
                                    if found_nid:
                                        eni_describe_ok[found_nid] = True
                                        iid = str((ni.get("Attachment") or {}).get("InstanceId") or "").strip()
                                        if iid:
                                            eni_to_instances.setdefault(found_nid, set()).add(iid)
                            except (ClientError, BotoCoreError):
                                eni_describe_ok[nid] = False
                    else:
                        code = exc.response.get("Error", {}).get("Code", "Error")
                        errors.append(f"DescribeNetworkInterfaces({region}): {code}")
                        for nid in batch:
                            eni_describe_ok[nid] = False
        except BotoCoreError as exc:
            errors.append(f"DescribeNetworkInterfaces({region}): {type(exc).__name__}")

        for nid in wanted_enis:
            attached = sorted(eni_to_instances.get(nid) or [])
            if attached:
                network_interfaces[nid] = {"status": "ASSOCIATED", "instanceIds": attached}
            elif eni_describe_ok.get(nid) is True:
                network_interfaces[nid] = {"status": "UNASSOCIATED", "instanceIds": []}
            else:
                network_interfaces[nid] = {"status": "UNABLE_TO_FETCH", "instanceIds": []}

    # --- Elastic IPs ---
    if wanted_eips:
        eip_describe_ok = False
        found_eips: dict[str, set[str]] = {}
        try:
            resp = ec2.describe_addresses()
            eip_describe_ok = True
            for addr in resp.get("Addresses", []):
                iid = str(addr.get("InstanceId") or "").strip()
                nid = str(addr.get("NetworkInterfaceId") or "").strip()
                if not iid and nid and nid in eni_to_instances:
                    linked = sorted(eni_to_instances[nid])
                else:
                    linked = [iid] if iid else []
                for key in (addr.get("AllocationId"), addr.get("PublicIp")):
                    k = str(key or "").strip()
                    if not k:
                        continue
                    found_eips.setdefault(k, set()).update(linked)
                    if linked:
                        eip_to_instances.setdefault(k, set()).update(linked)
        except (ClientError, BotoCoreError) as exc:
            code = exc.response.get("Error", {}).get("Code", "Error") if isinstance(exc, ClientError) else type(exc).__name__
            errors.append(f"DescribeAddresses({region}): {code}")

        for key in wanted_eips:
            attached = sorted(eip_to_instances.get(key) or [])
            if attached:
                elastic_ips[key] = {"status": "ASSOCIATED", "instanceIds": attached}
            elif eip_describe_ok and key in found_eips:
                elastic_ips[key] = {"status": "UNASSOCIATED", "instanceIds": []}
            else:
                elastic_ips[key] = {"status": "UNABLE_TO_FETCH", "instanceIds": []}

    # --- Snapshots (linked to instance via source VolumeId) ---
    if wanted_snaps:
        snap_describe_ok: dict[str, bool] = {}
        snap_vol_map: dict[str, str] = {}
        try:
            for batch in _chunked(wanted_snaps):
                try:
                    resp = ec2.describe_snapshots(SnapshotIds=batch)
                    for sn in resp.get("Snapshots", []):
                        sid = str(sn.get("SnapshotId") or "").strip()
                        if not sid:
                            continue
                        snap_describe_ok[sid] = True
                        vid = str(sn.get("VolumeId") or "").strip()
                        if vid:
                            snap_vol_map[sid] = vid
                except ClientError as exc:
                    if _is_not_found_error(exc) and len(batch) > 1:
                        for sid in batch:
                            try:
                                resp = ec2.describe_snapshots(SnapshotIds=[sid])
                                for sn in resp.get("Snapshots", []):
                                    found_sid = str(sn.get("SnapshotId") or "").strip()
                                    if found_sid:
                                        snap_describe_ok[found_sid] = True
                                        vid = str(sn.get("VolumeId") or "").strip()
                                        if vid:
                                            snap_vol_map[found_sid] = vid
                            except (ClientError, BotoCoreError):
                                snap_describe_ok[sid] = False
                    else:
                        code = exc.response.get("Error", {}).get("Code", "Error")
                        errors.append(f"DescribeSnapshots({region}): {code}")
                        for sid in batch:
                            snap_describe_ok[sid] = False
        except BotoCoreError as exc:
            errors.append(f"DescribeSnapshots({region}): {type(exc).__name__}")

        for sid in wanted_snaps:
            vid = snap_vol_map.get(sid, "")
            attached = sorted(vol_to_instances.get(vid) or []) if vid else []
            if attached:
                snapshots[sid] = {"status": "ASSOCIATED", "instanceIds": attached, "volumeId": vid}
            elif snap_describe_ok.get(sid) is True and describe_instances_ok:
                snapshots[sid] = {"status": "UNASSOCIATED", "instanceIds": [], "volumeId": vid}
            else:
                snapshots[sid] = {"status": "UNABLE_TO_FETCH", "instanceIds": [], "volumeId": vid}

    # --- AMIs ---
    if wanted_amis:
        ami_describe_ok: dict[str, bool] = {}
        try:
            for batch in _chunked(wanted_amis):
                try:
                    resp = ec2.describe_images(ImageIds=batch)
                    for img in resp.get("Images", []):
                        aid = str(img.get("ImageId") or "").strip()
                        if aid:
                            ami_describe_ok[aid] = True
                except ClientError as exc:
                    if _is_not_found_error(exc) and len(batch) > 1:
                        for aid in batch:
                            try:
                                resp = ec2.describe_images(ImageIds=[aid])
                                for img in resp.get("Images", []):
                                    found_aid = str(img.get("ImageId") or "").strip()
                                    if found_aid:
                                        ami_describe_ok[found_aid] = True
                            except (ClientError, BotoCoreError):
                                ami_describe_ok[aid] = False
                    else:
                        code = exc.response.get("Error", {}).get("Code", "Error")
                        errors.append(f"DescribeImages({region}): {code}")
                        for aid in batch:
                            ami_describe_ok[aid] = False
        except BotoCoreError as exc:
            errors.append(f"DescribeImages({region}): {type(exc).__name__}")

        for aid in wanted_amis:
            attached = sorted(ami_to_instances.get(aid) or [])
            if attached:
                amis[aid] = {"status": "ASSOCIATED", "instanceIds": attached}
            elif ami_describe_ok.get(aid) is True and describe_instances_ok:
                amis[aid] = {"status": "UNASSOCIATED", "instanceIds": []}
            else:
                amis[aid] = {"status": "UNABLE_TO_FETCH", "instanceIds": []}

    return {
        "region": region,
        "describeInstancesOk": describe_instances_ok,
        "instances": instances,
        "volumes": volumes,
        "securityGroups": security_groups,
        "networkInterfaces": network_interfaces,
        "elasticIps": elastic_ips,
        "snapshots": snapshots,
        "amis": amis,
        "errors": errors,
    }


def main() -> int:
    raw = sys.stdin.read()
    payload = json.loads(raw or "{}")
    regions_req = payload.get("regions") or []

    try:
        session = _create_base_session(payload)
    except (ClientError, BotoCoreError) as exc:
        code = exc.response.get("Error", {}).get("Code", "Error") if isinstance(exc, ClientError) else type(exc).__name__
        print(json.dumps({"ok": False, "error": f"STS AssumeRole/Session failed: {code}", "regions": {}}))
        return 0

    result_regions: dict[str, Any] = {}
    for req in regions_req:
        region = str(req.get("region") or "").strip()
        if not region:
            continue
        try:
            result_regions[region] = _inspect_region(session, req)
        except Exception as exc:  # noqa: BLE001
            result_regions[region] = {
                "region": region,
                "describeInstancesOk": False,
                "instances": {},
                "volumes": {},
                "securityGroups": {},
                "networkInterfaces": {},
                "elasticIps": {},
                "snapshots": {},
                "amis": {},
                "errors": [f"Region lookup error ({region}): {type(exc).__name__}"],
            }

    print(json.dumps({"ok": True, "regions": result_regions}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
