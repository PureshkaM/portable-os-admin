"""Запись только нового файла испытательного USB. Не принимает имя блочного устройства."""
import os
from pathlib import Path
import subprocess as sp

from accept_image import lab
from portable_os_admin import crypto
from portable_os_admin.admin import access_actions, revocation_publish
from portable_os_admin.admin.image_trial import check_loop
from portable_os_admin.container import ContainerManager
from portable_os_admin.install import OSInstaller, distribution
from portable_os_admin.install.devices import DeviceLister
from portable_os_admin.session import AdminSession


def issue(container=None):
    os.umask(0o077)
    if container is None:
        container = lab()
    from accept_roles import authorize
    authorize(container, assignments=False)
    session = AdminSession(container)
    issuer = OSInstaller(session)
    image = Path.cwd() / "accepted.raw"
    directory = str(Path.cwd()/"release")
    meta = distribution.read_metadata(directory)
    signature = distribution.verify_distribution(directory, container.admin_secret, expected=meta)
    if signature.status != distribution.SIGNED_BY_THIS_CONTAINER:
        raise RuntimeError("Выпуск не подтверждён")
    phrase = crypto.generate_passphrase()
    with image.open("xb") as file:
        file.truncate(16 * 1024**3)
        info = os.fstat(file.fileno())
    issuer.image_file = (info.st_dev, info.st_ino)
    with Path("lab/usb.pass").open("x") as secret:
        secret.write(phrase)
    loop = sp.check_output(["losetup", "-f", "--show", "--partscan", str(image)], text=True).strip()
    try:
        device = DeviceLister().describe(loop)
        check_loop(device, issuer.image_file)
        result = issuer.deploy_distribution(device, directory, phrase.encode(), dry_run=False, confirm_device=loop,
            on_step=lambda i,n,t: print(i,n,t,flush=True), media_owner="Испытательный стенд",
            media_name="Проверка РЕД ОС", accepted_signature=signature)
        if issuer.unreleased_resources:
            raise RuntimeError("Незакрытые тома")
    finally:
        check_loop(DeviceLister().describe(loop), issuer.image_file)
        sp.run(["losetup", "-d", loop], check=True)
    if sp.check_output(["losetup", "-j", str(image)]):
        raise RuntimeError("Диск занят")
    record = result.media_record
    ContainerManager().save(container)
    revocation_publish.publish_record(container, record.media_id)
    api = access_actions.client(container)
    api.issue_identity(record.media_id, "demo-qa", record.device_public_key_b64, record.assignment_public_key_b64)
    record.employee_id = "demo-qa"
    ContainerManager().save(container)
    print("Подтверждена выдача с новой идентичностью", flush=True)
    sp.run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(image), "usb.qcow2"], check=True)
    sp.run(["qemu-img", "check", "usb.qcow2"], check=True)
    sp.run(["qemu-img", "compare", "-f", "raw", "-F", "qcow2", str(image), "usb.qcow2"], check=True)
    from approved_guest import seal
    seal(container, record, Path("usb.qcow2"))
    session.close()


if __name__ == "__main__":
    issue()
