// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * Phase 4.3 Semantic Test Fixture
 *
 * This fixture contains unambiguous examples of:
 * - CALLBACK: functions that perform external calls and resume execution
 * - TRANSFERS_TOKEN: token transfer operations (ERC-20 style)
 * - AUTHORIZES: functions that establish or modify authorization
 * - PRIVILEGED_OPERATION: operations protected by authorization guards
 */

// === CALLBACK EXAMPLES ===

contract CallbackExamples {
    // Genuine callback: external call followed by execution resumption
    function executeWithCallback(address target, bytes memory data) public returns (bool success, bytes memory result) {
        (success, result) = target.call(data);  // External call
        // Execution resumes here - this is the callback aspect
        if (success) {
            // Post-call processing
            emit CallbackSuccess(result);
        }
        return (success, result);
    }

    // Another callback pattern
    function relayCall(address target, uint256 value) public {
        (bool success,) = target.call{value: value}("");  // External call with value
        // Execution resumes here
        if (success) {
            emit RelaySuccess();
        }
    }

    // Event for callback success
    event CallbackSuccess(bytes result);
    event RelaySuccess();

    // NOT a callback: ordinary external call with no resumption
    function simpleExternalCall(address target) public {
        target.call("");  // External call but no meaningful execution after
        // Function ends immediately after call
    }

    // NOT a callback: view/pure functions (no state changes possible after call)
    function viewCall(address target) public view returns (bool) {
        return false;  // No external call, so definitely not a callback
    }
}

// === TRANSFERS_TOKEN EXAMPLES ===

// Simple ERC-20 like token interface
interface IToken {
    function transfer(address recipient, uint256 amount) external returns (bool);
    function transferFrom(address sender, address recipient, uint256 amount) external returns (bool);
}

// Simple token implementation
contract SimpleToken {
    mapping(address => uint256) public balanceOf;

    function transfer(address recipient, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "Insufficient balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[recipient] += amount;
        return true;
    }

    function transferFrom(address sender, address recipient, uint256 amount) external returns (bool) {
        require(balanceOf[sender] >= amount, "Insufficient balance");
        balanceOf[sender] -= amount;
        balanceOf[recipient] += amount;
        return true;
    }
}

contract TokenExamples {
    SimpleToken public token;

    // TRANSFERS_TOKEN: standard transfer
    function sendTokens(address recipient, uint256 amount) public {
        token.transfer(recipient, amount);  // TRANSFERS_TOKEN
    }

    // TRANSFERS_TOKEN: transferFrom
    function sendTokensFrom(address sender, address recipient, uint256 amount) public {
        token.transferFrom(sender, recipient, amount);  // TRANSFERS_TOKEN
    }

    // NOT TRANSFERS_TOKEN: arbitrary function named transfer (not on address)
    function transferInternal(uint256 amount) public pure returns (uint256) {
        return amount * 2;  // Just arithmetic, not token transfer
    }

    // NOT TRANSFERS_TOKEN: transfer to non-address (literal, struct, etc.)
    function transferToLiteral() public {
        uint256 x = 5;  // Not a token transfer
    }
}

// === AUTHORIZES EXAMPLES ===

contract AuthorizationExamples {
    mapping(address => bool) public isAuthorized;
    address public owner;
    mapping(address => mapping(address => bool)) public roles;

    // AUTHORIZES: granting role/authorization
    function grantAccess(address user) public {
        isAuthorized[user] = true;  // AUTHORIZES (granting authorization)
    }

    // AUTHORIZES: transferring ownership
    function transferOwnership(address newOwner) public {
        owner = newOwner;  // AUTHORIZES (transferring ownership)
    }

    // AUTHORIZES: role assignment
    function assignRole(address user, address roleAdmin) public {
        roles[roleAdmin][user] = true;  // AUTHORIZES (role assignment)
    }

    // NOT AUTHORIZES: require check (checks authorization but doesn't establish it)
    function checkAccess(address user) public view returns (bool) {
        return isAuthorized[user];  // Just checking, not granting
    }

    // NOT AUTHORIZES: reading authorization state
    function getAuthorizationStatus(address user) public view returns (bool) {
        return isAuthorized[user];  // Just reading, not establishing
    }
}

// === PRIVILEGED_OPERATION EXAMPLES ===

contract PrivilegedOperationsExamples {
    address public owner;
    mapping(address => bool) public isAdmin;

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    modifier onlyAdmin() {
        require(isAdmin[msg.sender], "Not admin");
        _;
    }

    // PRIVILEGED_OPERATION: protected by onlyOwner modifier
    function privilegedFunction() public onlyOwner {
        // This operation is privileged - only owner can call it
    }

    // PRIVILEGED_OPERATION: protected by onlyAdmin modifier
    function adminFunction() public onlyAdmin {
        // This operation is privileged - only admin can call it
    }

    // NOT PRIVILEGED_OPERATION: public function (no authorization required)
    function publicFunction() public {
        // Anyone can call this
    }

    // NOT PRIVILEGED_OPERATION: internal function (accessibility, not privilege)
    function internalFunction() internal {
        // Internal accessibility, not privilege concept
    }
}

// === BASE CONTRACTS FOR TESTING ===

interface ICallbackTarget {
    function callback(address from, bytes calldata data) external;
}

contract CallbackTarget is ICallbackTarget {
    address public lastCaller;
    bytes public lastData;

    function callback(address from, bytes calldata data) external override {
        lastCaller = from;
        lastData = bytes(data);
    }
}