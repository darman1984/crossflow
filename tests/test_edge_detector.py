"""Unit tests for multi-monitor edge detection, corner deadzones, dwell, and return mapping."""

from __future__ import annotations

import unittest

from shared.device_store import SERVER_NODE_ID, MonitorRect, TopologyNode
from server_windows.edge_detector import EdgeDetector


class TestEdgeDetector(unittest.TestCase):
    def _build_dual_monitor_detector(self, dwell_ms: int = 0) -> EdgeDetector:
        # Two side-by-side 1920x1080 monitors on main PC -> bounding box (0, 0, 3840, 1080)
        monitors = [
            MonitorRect("DISPLAY1", "Main 1", 0, 0, 1920, 1080, 1.0, True),
            MonitorRect("DISPLAY2", "Main 2", 1920, 0, 1920, 1080, 1.0, False),
        ]
        nodes = [
            TopologyNode(SERVER_NODE_ID, "MainPC", "server", 0, 0, 3840, 1080, 3840, 1080, 1.0, True),
            # Right side: Sub Windows PC
            TopologyNode("win-right", "SubPC", "windows", 3840, 0, 1920, 1080, 1920, 1080, 1.0, True),
            # Left side: Android Galaxy phone positioned vertically centered
            TopologyNode("android-left", "Galaxy", "android", -480, 140, 480, 800, 1080, 2340, 2.25, True),
            # Top side: Tablet/Monitor above Monitor 1
            TopologyNode("win-top", "TopPC", "windows", 0, -1080, 1920, 1080, 1920, 1080, 1.0, True),
        ]
        return EdgeDetector(
            monitors=monitors,
            nodes=nodes,
            edge_margin_px=1,
            enable_corner_deadzone=True,
            corner_deadzone_px=32,
            edge_dwell_ms=dwell_ms,
        )

    def test_internal_monitor_seam_never_triggers(self) -> None:
        det = self._build_dual_monitor_detector()
        # Cursor at seam between Display 1 (x=1919) and Display 2 (x=1920)
        self.assertIsNone(det.check_cursor(1919, 540))
        self.assertIsNone(det.check_cursor(1920, 540))

    def test_right_edge_switches_to_sub_pc(self) -> None:
        det = self._build_dual_monitor_detector()
        tr = det.check_cursor(3839, 540, connected_ids={"win-right", "android-left"})
        self.assertIsNotNone(tr)
        assert tr is not None
        self.assertEqual(tr.target_node_id, "win-right")
        self.assertEqual(tr.server_edge, "right")
        self.assertEqual(tr.target_entry_edge, "left")
        self.assertAlmostEqual(tr.norm_pos, 0.5, places=2)

    def test_left_edge_switches_to_android_within_vertical_span(self) -> None:
        det = self._build_dual_monitor_detector()
        # Android spans y=140..940; y=540 is dead center -> norm_pos ~ 0.5
        tr = det.check_cursor(0, 540, connected_ids={"android-left"})
        self.assertIsNotNone(tr)
        assert tr is not None
        self.assertEqual(tr.target_node_id, "android-left")
        self.assertEqual(tr.target_entry_edge, "right")
        self.assertAlmostEqual(tr.norm_pos, 0.5, places=2)

        # Outside Android's vertical span (y=60) should NOT switch
        self.assertIsNone(det.check_cursor(0, 60, connected_ids={"android-left"}))

    def test_top_edge_routing(self) -> None:
        det = self._build_dual_monitor_detector()
        tr = det.check_cursor(960, 0, connected_ids={"win-top"})
        self.assertIsNotNone(tr)
        assert tr is not None
        self.assertEqual(tr.target_node_id, "win-top")
        self.assertEqual(tr.target_entry_edge, "bottom")
        self.assertAlmostEqual(tr.norm_pos, 0.5, places=2)

        # Above Monitor 2 (x=2800) there is no top device -> should NOT switch
        self.assertIsNone(det.check_cursor(2800, 0, connected_ids={"win-top"}))

    def test_corner_deadzone_blocks_accidental_close_button_trigger(self) -> None:
        det = self._build_dual_monitor_detector()
        # Near top-right corner of Display 2 (window [X] button)
        self.assertIsNone(det.check_cursor(3839, 10, connected_ids={"win-right"}))
        # Near bottom-right corner
        self.assertIsNone(det.check_cursor(3839, 1070, connected_ids={"win-right"}))
        # Safely inside vertical range triggers
        self.assertIsNotNone(det.check_cursor(3839, 100, connected_ids={"win-right"}))

    def test_disconnected_device_is_ignored(self) -> None:
        det = self._build_dual_monitor_detector()
        self.assertIsNone(det.check_cursor(3839, 540, connected_ids=set()))

    def test_dwell_time_prevents_instant_trigger(self) -> None:
        det = self._build_dual_monitor_detector(dwell_ms=150)
        self.assertIsNone(det.check_cursor(3839, 540, connected_ids={"win-right"}, now=10.00))
        self.assertIsNone(det.check_cursor(3839, 540, connected_ids={"win-right"}, now=10.10))
        tr = det.check_cursor(3839, 540, connected_ids={"win-right"}, now=10.16)
        self.assertIsNotNone(tr)
        assert tr is not None
        self.assertEqual(tr.target_node_id, "win-right")

    def test_return_point_mapping(self) -> None:
        det = self._build_dual_monitor_detector()
        # Returning from right-side SubPC via its left edge at norm_pos=0.25
        # Pixel coordinates are 0-indexed (0..3839), so 8px inset from right edge is 3839 - 8 = 3831
        rx, ry = det.map_return_point("win-right", "left", 0.25, inset_px=8)
        self.assertEqual(rx, 3839 - 8)
        self.assertEqual(ry, int(0.25 * 1080))

        # Returning from left-side Android via its right edge at norm_pos=0.5 -> y=140+400=540
        ax, ay = det.map_return_point("android-left", "right", 0.5, inset_px=8)
        self.assertEqual(ax, 8)
        self.assertEqual(ay, 540)


if __name__ == "__main__":
    unittest.main()
