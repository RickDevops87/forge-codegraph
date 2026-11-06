// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRemote { function ping(uint256 value) external returns (bool); }

contract Fixture {
    uint256 public value;
    address public owner;
    mapping(address => bool) public admins;
    IRemote public remote;

    modifier onlyOwner() {
        require(msg.sender == owner, "owner");
        _;
    }

    constructor(IRemote remote_) {
        owner = msg.sender;
        remote = remote_;
    }

    function getValue() public view returns (uint256) {
        return value;
    }

    function setValue(uint256 next) public onlyOwner {
        value = next;
        _touch();
    }

    function roleSet(uint256 next) external {
        require(admins[msg.sender], "admin");
        value = next;
    }

    function deposit() external payable {
        value += msg.value;
    }

    function callRemote() external returns (bool) {
        return remote.ping(value);
    }

    function sendNative(address payable recipient) external onlyOwner {
        (bool ok,) = recipient.call{value: 1 wei}("");
        require(ok);
    }

    function runDelegate(address implementation, bytes calldata data)
        external onlyOwner returns (bytes memory)
    {
        (bool ok, bytes memory result) = implementation.delegatecall(data);
        require(ok);
        return result;
    }

    function _touch() internal { value = value + 1; }
    receive() external payable { value += msg.value; }
    fallback() external payable {}
}
