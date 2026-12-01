from lessonpass import archive, desk
from lessonpass.crypto import Secrets
from lessonpass.operations import Service
from lessonpass.storage import Store

from support import DeskCase, LocalClient, NEXT_PIN, OTHER, PASSWORDS, PIN, SITE


class RotationCase(DeskCase):
    def reopen(self, key: Secrets | None = None):
        """用给定密钥文件重新打开同一数据库，模拟轮换期间按原安排重启。"""
        store = Store(self.lab.store.path, key or self.lab.secrets, self.lab.clock)
        service = Service(store)
        return store, LocalClient(service)

    def prepare_rotation(self):
        return self.owner.call("rotation/prepare")

    def activate_rotation(self, prep, window=3600):
        return self.owner.call("rotation/activate", window_seconds=window)

    def reopen_with_new_key(self, prep):
        new_key = Secrets(bytes.fromhex(prep["service_key"]))
        store, api = self.reopen(new_key)
        return store, api, new_key

    def staff_on(self, api, username):
        return api.as_staff(
            api.call("staff/login", username=username, password=PASSWORDS[username])["staff_session"]
        )

    def restaff(self, api):
        return (
            self.staff_on(api, "owner"),
            self.staff_on(api, "clerk01"),
            self.staff_on(api, "review01"),
        )

    def legacy_terminal_with_member(self):
        row = self.owner.call("terminals/provision", site=SITE, label="阅读室数字键盘")
        device = self.api.at_terminal(row["terminal_secret"])
        member = self.activate(row, device)
        return row, device, member


class PreparationAndStatus(RotationCase):
    def test_not_started_status_is_visible_without_any_rotation(self):
        status = self.owner.call("rotation/status")
        self.assertEqual("not_started", status["state"])
        self.assertEqual(1, status["generation"])
        self.assertEqual(0, status["remaining"]["member_pins"])

    def test_prepare_is_owner_only_and_double_prepare_conflicts(self):
        self.error("outside_scope", self.review, "rotation/prepare")
        prep = self.prepare_rotation()
        self.assertEqual(2, prep["generation"])
        self.assertEqual("prepared", prep["state"])
        self.assertEqual(64, len(prep["service_key"]))
        self.error("rotation_in_progress", self.owner, "rotation/prepare")
        status = self.owner.call("rotation/status")
        self.assertEqual("prepared", status["state"])

    def test_activate_requires_prepare_and_validates_window(self):
        self.error("rotation_not_prepared", self.owner, "rotation/activate", window_seconds=3600)
        self.prepare_rotation()
        self.error("invalid_request", self.owner, "rotation/activate", window_seconds=30)
        self.error("invalid_request", self.owner, "rotation/activate", window_seconds=10 ** 9)
        active = self.owner.call("rotation/activate", window_seconds=60)
        self.assertEqual("active", active["state"])
        self.assertEqual(60, active["seconds_remaining"])

    def test_status_lists_remaining_legacy_credentials(self):
        row, device, member = self.legacy_terminal_with_member()
        seat, _ = self.login(device, member)
        other = self.owner.call("terminals/provision", site=OTHER, label="桥边备用终端")
        prep = self.prepare_rotation()
        status = self.owner.call("rotation/status")
        remaining = status["remaining"]
        self.assertEqual(1, remaining["key_epoch"])
        self.assertEqual(1, remaining["member_pins"])
        self.assertEqual(2, remaining["active_terminals"])
        self.assertEqual(1, remaining["live_seats"])
        self.assertEqual(row["terminal_id"], remaining["legacy_seats"][0]["terminal_id"])
        self.assertEqual(
            sorted(t["terminal_id"] for t in remaining["terminals"]),
            sorted([row["terminal_id"], other["terminal_id"]]),
        )


class WindowPromises(RotationCase):
    def test_pre_activation_seat_and_pickup_keep_original_rules(self):
        row, device, member = self.legacy_terminal_with_member()
        seat, _ = self.login(device, member)
        self.prepare_rotation()
        # 预备阶段不改变任何凭据核验
        self.assertEqual(member["member_id"], seat.call("member/profile")["member_id"])
        seat.call("member/logout")
        pending = self.member()
        voucher = self.approve(self.submit(pending, row))
        self.collect(device, pending, voucher)
        self.assertEqual("prepared", self.owner.call("rotation/status")["state"])

    def test_legacy_credentials_remain_valid_but_new_issuance_uses_new_key(self):
        row, device, member = self.legacy_terminal_with_member()
        old_seat, _ = self.login(device, member)
        prep = self.prepare_rotation()
        self.activate_rotation(prep)
        store, api, _ = self.reopen_with_new_key(prep)
        # 生效前已开的席位继续可用
        carried = api.at_terminal(device.credentials.terminal, old_seat.credentials.member)
        self.assertEqual(member["member_id"], carried.call("member/profile")["member_id"])
        carried.call("member/logout")
        # 人员一次正常核验后，口令迁移到新密钥
        new_device = api.at_terminal(device.credentials.terminal)
        challenge = new_device.call("member/begin")["challenge"]
        new_device.call("member/login", challenge=challenge, badge=member["badge"], pin=PIN)
        with store.transaction() as tx:
            self.assertEqual(tx.secrets.generation, tx.one(
                "SELECT key_epoch FROM member WHERE member_id=?", (member["member_id"],))["key_epoch"])

    def test_wrong_pin_held_member_and_disabled_staff_keep_original_rules(self):
        row, device, member = self.legacy_terminal_with_member()
        prep = self.prepare_rotation()
        self.activate_rotation(prep)
        _, api, _ = self.reopen_with_new_key(prep)
        owner, clerk, review = self.restaff(api)
        terminal = api.at_terminal(device.credentials.terminal)
        # 错误口令仍是统一身份失败
        challenge = terminal.call("member/begin")["challenge"]
        self.error("identity_unavailable", terminal, "member/login", challenge=challenge,
                   badge=member["badge"], pin=NEXT_PIN)
        # 挂失学员依旧无法核验
        review.call("roster/hold", site=SITE, member_id=member["member_id"], reason="报告遗失")
        challenge = terminal.call("member/begin")["challenge"]
        self.error("identity_unavailable", terminal, "member/login", challenge=challenge,
                   badge=member["badge"], pin=PIN)
        # 已停用工作人员仍无法登录
        owner.call("staff/availability", username="clerk01", enabled=False)
        self.error("identity_unavailable", api, "staff/login",
                   username="clerk01", password="sample clerk phrase 2")

    def test_rotated_terminal_cannot_open_seats_with_old_secret(self):
        row, device, member = self.legacy_terminal_with_member()
        prep = self.prepare_rotation()
        self.activate_rotation(prep)
        _, api, _ = self.reopen_with_new_key(prep)
        owner, _, _ = self.restaff(api)
        rotated = owner.call("terminals/rotate", terminal_id=row["terminal_id"])
        self.assertEqual(2, rotated["revision"])
        old = api.at_terminal(device.credentials.terminal)
        self.error("identity_unavailable", old, "member/begin")
        fresh = api.at_terminal(rotated["terminal_secret"])
        challenge = fresh.call("member/begin")["challenge"]
        fresh.call("member/login", challenge=challenge, badge=member["badge"], pin=PIN)

    def test_pre_issued_pickup_code_still_respects_updated_terminal(self):
        row, device, member = self.legacy_terminal_with_member()
        pending = self.member()
        voucher = self.approve(self.submit(pending, row))
        prep = self.prepare_rotation()
        self.activate_rotation(prep)
        _, api, _ = self.reopen_with_new_key(prep)
        owner, _, _ = self.restaff(api)
        # 指定设备在窗口内更新凭据后，切换前发出的领用码不能再对上该设备
        rotated = owner.call("terminals/rotate", terminal_id=row["terminal_id"])
        target = api.at_terminal(rotated["terminal_secret"])
        self.error("identity_unavailable", target, "member/collect", code=voucher["pickup_code"],
                   badge=pending["badge"], next_pin=NEXT_PIN)
        # 领用码仍受原 10 分钟时限约束
        self.lab.clock.advance(desk.PICKUP_AGE + 1)
        self.error("identity_unavailable", target, "member/collect", code=voucher["pickup_code"],
                   badge=pending["badge"], next_pin=NEXT_PIN)

    def test_cancelled_or_collected_permit_is_not_revived_by_window(self):
        row, device, member = self.legacy_terminal_with_member()
        ticket = self.approve(self.submit(member, row, "recovery"))
        self.collect(device, member, ticket, NEXT_PIN)
        prep = self.prepare_rotation()
        self.activate_rotation(prep)
        _, api, _ = self.reopen_with_new_key(prep)
        terminal = api.at_terminal(device.credentials.terminal)
        # 已领取的码重放仍被拒绝
        self.error("identity_unavailable", terminal, "member/collect", code=ticket["pickup_code"],
                   badge=member["badge"], next_pin=PIN)

    def test_restart_with_either_key_file_keeps_one_global_deadline(self):
        row, device, member = self.legacy_terminal_with_member()
        prep = self.prepare_rotation()
        active = self.owner.call("rotation/activate", window_seconds=3600)
        deadline = active["deadline"]
        # 旧密钥文件重启：窗口截止时间不变
        _, old_api = self.reopen()
        self.assertEqual(deadline, self.staff_on(old_api, "owner").call("rotation/status")["deadline"])
        # 新密钥文件重启：截止时间仍是同一个全局值，不被任何站点延迟
        _, new_api, _ = self.reopen_with_new_key(prep)
        self.assertEqual(deadline, self.staff_on(new_api, "owner").call("rotation/status")["deadline"])

    def test_new_key_file_is_rejected_during_prepared_phase(self):
        prep = self.prepare_rotation()
        new_key = Secrets(bytes.fromhex(prep["service_key"]))
        store = Store(self.lab.store.path, new_key, self.lab.clock)
        with self.assertRaisesRegex(RuntimeError, "预备阶段"):
            with store.transaction():
                pass


class ClosingTheWindow(RotationCase):
    def test_close_requires_active_window_and_respects_deadline(self):
        self.error("rotation_not_active", self.owner, "rotation/close")
        prep = self.prepare_rotation()
        self.activate_rotation(prep)
        self.error("rotation_window_open", self.owner, "rotation/close")

    def test_close_retires_old_key_and_strands_unmigrated_credentials(self):
        row, device, member = self.legacy_terminal_with_member()
        visitor = self.activate(row, self.api.at_terminal(row["terminal_secret"]))
        old_seat, _ = self.login(device, visitor)
        # 另一台始终未更新凭据的旧终端
        stale_row = self.owner.call("terminals/provision", site=OTHER, label="桥边备用终端")
        prep = self.prepare_rotation()
        self.activate_rotation(prep, window=60)
        store, api, _ = self.reopen_with_new_key(prep)
        # 值班员在窗口内先完成自身迁移，保留收尾能力
        owner = api.as_staff(api.call(
            "staff/login", username="owner", password="sample owner phrase 1")["staff_session"])
        self.lab.clock.advance(61)
        report = owner.call("rotation/close")
        self.assertEqual("closed", report["state"])
        # 旧席位被结束
        self.error("identity_unavailable",
                   api.at_terminal(device.credentials.terminal, old_seat.credentials.member),
                   "member/profile")
        # 未迁移学员的旧口令不再可用，须走现场核验与补发
        reissued = owner.call("terminals/provision", site=SITE, label="收尾终端")
        terminal = api.at_terminal(reissued["terminal_secret"])
        challenge = terminal.call("member/begin")["challenge"]
        self.error("identity_unavailable", terminal, "member/login", challenge=challenge,
                   badge=visitor["badge"], pin=PIN)
        # 未更新的旧设备凭据不能再建立新登录
        self.error("identity_unavailable", api.at_terminal(stale_row["terminal_secret"]), "member/begin")
        # 旧密钥文件从此被拒绝
        with self.assertRaisesRegex(RuntimeError, "密钥与现有数据库不匹配"):
            with Store(self.lab.store.path, self.lab.secrets, self.lab.clock).transaction():
                pass
        # 新密钥下管理员可正常登录并再次发起轮换
        again = api.call("staff/login", username="owner", password="sample owner phrase 1")
        second = api.as_staff(again["staff_session"]).call("rotation/prepare")
        self.assertEqual(3, second["generation"])

    def test_close_cancels_unmigrated_open_permits_with_audit_trail(self):
        row, device, member = self.legacy_terminal_with_member()
        pending = self.member()
        ticket = self.submit(pending, row)
        prep = self.prepare_rotation()
        self.activate_rotation(prep, window=60)
        store, api, _ = self.reopen_with_new_key(prep)
        owner, _, review = self.restaff(api)
        self.lab.clock.advance(61)
        owner.call("rotation/close")
        review2 = self.staff_on(api, "review01")
        cancelled = review2.call("permits/list", site=SITE, state="cancelled")["permits"]
        self.assertIn(ticket["permit_id"], [item["permit_id"] for item in cancelled])
        events = owner.call("audit/list", after=0, limit=100)["events"]
        self.assertIn("key_rotation_closed", [event["action"] for event in events])
        closing = next(event for event in events if event["action"] == "key_rotation_closed")
        self.assertEqual(1, closing["detail"]["cancelled_permits"])

    def test_migrated_credentials_keep_working_after_close(self):
        row, device, member = self.legacy_terminal_with_member()
        prep = self.prepare_rotation()
        self.activate_rotation(prep, window=60)
        store, api, _ = self.reopen_with_new_key(prep)
        owner, _, _ = self.restaff(api)
        # 终端与学员都在窗口内迁移
        rotated = owner.call("terminals/rotate", terminal_id=row["terminal_id"])
        terminal = api.at_terminal(rotated["terminal_secret"])
        challenge = terminal.call("member/begin")["challenge"]
        terminal.call("member/login", challenge=challenge, badge=member["badge"], pin=PIN)
        self.lab.clock.advance(61)
        owner.call("rotation/close")
        # 关闭后设备凭据须按既有流程重新部署；已迁移的学员口令不受影响
        fresh_row = owner.call("terminals/provision", site=SITE, label="新窗口终端")
        terminal = api.at_terminal(fresh_row["terminal_secret"])
        again = terminal.call("member/begin")["challenge"]
        seat = terminal.call("member/login", challenge=again, badge=member["badge"], pin=PIN)
        client = api.at_terminal(fresh_row["terminal_secret"], seat["member_session"])
        self.assertEqual(member["member_id"], client.call("member/profile")["member_id"])

    def test_a_further_rotation_tracks_generations_across_closed_windows(self):
        row, device, member = self.legacy_terminal_with_member()
        first = self.prepare_rotation()
        self.activate_rotation(first, window=60)
        store, api, _ = self.reopen_with_new_key(first)
        owner, _, _ = self.restaff(api)
        self.lab.clock.advance(61)
        owner.call("rotation/close")
        # 首个窗口关闭后，部署使用第 2 代密钥；再发起的轮换应进入第 3 代
        self.assertEqual(2, owner.call("rotation/status")["generation"])
        second = owner.call("rotation/prepare")
        self.assertEqual(3, second["generation"])
        self.assertEqual("prepared", owner.call("rotation/status")["state"])
        # 预备阶段仍由当前（第 2 代）密钥提供服务，新密钥文件尚不能启用
        with store.transaction() as tx:
            self.assertEqual(2, tx.secrets.generation)
        third_key = Secrets(bytes.fromhex(second["service_key"]))
        with self.assertRaisesRegex(RuntimeError, "预备阶段"):
            with Store(self.lab.store.path, third_key, self.lab.clock).transaction():
                pass
        owner.call("rotation/activate", window_seconds=60)
        # 生效后第 3 代密钥文件可打开，并把第 2 代作为历史密钥
        _, api3 = self.reopen(third_key)
        owner3 = self.staff_on(api3, "owner")
        status = owner3.call("rotation/status")
        self.assertEqual(3, status["generation"])
        self.assertEqual(2, status["remaining"]["key_epoch"])


class RotationArchive(RotationCase):
    def test_restore_during_window_resets_to_single_key_deployment(self):
        row, device, member = self.legacy_terminal_with_member()
        prep = self.prepare_rotation()
        self.activate_rotation(prep, window=3600)
        snapshot = self.root / "window-backup.sqlite"
        archive.backup(self.lab.store, snapshot)
        recovered = self.root / "recovered.sqlite"
        report = archive.restore(
            snapshot, recovered, self.lab.secrets, "brand new owner phrase", clock=self.lab.clock,
        )
        self.assertEqual(2, report["sites_closed"])
        # 恢复后的库不携带任何轮换状态，运营仍可辨认这是尚未发起迁移的部署
        summary = archive.inspect(recovered, self.lab.secrets)
        self.assertIsNone(summary["rotation"])
        service = Service(Store(recovered, self.lab.secrets, self.lab.clock))
        api = LocalClient(service)
        status = api.as_staff(api.call(
            "staff/login", username="owner", password="brand new owner phrase")["staff_session"]
        ).call("rotation/status")
        self.assertEqual("not_started", status["state"])
        self.assertEqual(1, status["generation"])
