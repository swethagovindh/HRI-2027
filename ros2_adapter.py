from __future__ import annotations

import math
from typing import Any

import rclpy
from rclpy.action import ActionClient
from rclpy.node import Node

from geometry_msgs.msg import PoseStamped
from nav2_msgs.action import NavigateToPose


ROOM_POSES = {
    "Room 312": {
        "x": 1.0,
        "y": 0.5,
        "yaw": 0.0,
    },
    "Room 318": {
        "x": -0.5,
        "y": 1.0,
        "yaw": 1.57,
    },
}


class Nav2Adapter(Node):
    def __init__(self):
        super().__init__("hri_nav2_adapter")

        self.client = ActionClient(
            self,
            NavigateToPose,
            "navigate_to_pose",
        )

    def navigate(
        self,
        destination: str,
    ) -> dict[str, Any]:

        pose = ROOM_POSES.get(destination)

        if pose is None:
            return {
                "status": "REJECTED",
                "destination": destination,
                "adapter": "nav2",
                "reason": "Unknown destination",
            }

        self.get_logger().info(
            f"Waiting for Nav2 action server..."
        )

        if not self.client.wait_for_server(
            timeout_sec=10.0
        ):
            return {
                "status": "ERROR",
                "destination": destination,
                "adapter": "nav2",
                "reason": "Nav2 action server unavailable",
            }

        goal = NavigateToPose.Goal()

        goal.pose = PoseStamped()
        goal.pose.header.frame_id = "map"
        goal.pose.header.stamp = (
            self.get_clock()
            .now()
            .to_msg()
        )

        goal.pose.pose.position.x = pose["x"]
        goal.pose.pose.position.y = pose["y"]
        goal.pose.pose.position.z = 0.0

        yaw = pose["yaw"]

        goal.pose.pose.orientation.z = (
            math.sin(yaw / 2.0)
        )

        goal.pose.pose.orientation.w = (
            math.cos(yaw / 2.0)
        )

        self.get_logger().info(
            f"Navigating to {destination}: "
            f"x={pose['x']}, "
            f"y={pose['y']}, "
            f"yaw={yaw}"
        )

        goal_future = (
            self.client.send_goal_async(goal)
        )

        rclpy.spin_until_future_complete(
            self,
            goal_future,
        )

        goal_handle = goal_future.result()

        if not goal_handle.accepted:
            return {
                "status": "REJECTED",
                "destination": destination,
                "adapter": "nav2",
                "reason": "Navigation goal rejected",
            }

        result_future = (
            goal_handle.get_result_async()
        )

        rclpy.spin_until_future_complete(
            self,
            result_future,
        )

        result = result_future.result()

        if result.status == 4:
            return {
                "status": "ARRIVED",
                "destination": destination,
                "adapter": "nav2",
                "x": pose["x"],
                "y": pose["y"],
                "yaw": pose["yaw"],
            }

        return {
            "status": "FAILED",
            "destination": destination,
            "adapter": "nav2",
            "ros_status_code": result.status,
        }


def navigate(
    destination: str,
) -> dict[str, Any]:

    rclpy.init()

    node = Nav2Adapter()

    try:
        return node.navigate(destination)

    finally:
        node.destroy_node()
        rclpy.shutdown()
