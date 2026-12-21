# Environment and configuration provenance

Historical evaluation: Ubuntu 24.04, Python 3.12, ROS 2 Jazzy, TurtleBot3 in Gazebo/Nav2.
The archived configuration field is gpt-5.6 in all 22 primary runs; the source uses temperature 0.
The exact provider snapshot, Python package versions, Nav2/Gazebo package revisions and complete
Nav2 parameter YAML were not saved in the primary result JSON files. Do not interpret a newly
captured local environment as the original environment unless independently established.
Dependencies are intentionally not falsely pinned. Capture versions on the original environment
if still available, before installing/upgrading packages:

    python -m pip list --format=freeze > configuration/local-python-versions.txt

To capture a running simulator's current parameters:

    ros2 param dump /controller_server > configuration/local-controller_server.yaml
    ros2 param dump /planner_server > configuration/local-planner_server.yaml
    ros2 param dump /bt_navigator > configuration/local-bt_navigator.yaml
    ros2 param dump /amcl > configuration/local-amcl.yaml
    dpkg-query -W 'ros-jazzy-nav2*' 'ros-jazzy-navigation2' > configuration/local-nav2-versions.txt

Review local captures for sensitive paths or identifiers before publishing. They are ignored by Git by default.
The paper makes no claim about an exact numerical positional tolerance. The coordinates in
ros2_adapter.py are target poses, not measured final robot poses.
