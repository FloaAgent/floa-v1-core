// SPDX-License-Identifier: MIT
pragma solidity 0.8.29;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";

/**
 * @title WithdrawalContract
 * @dev Withdrawal contract - users withdraw tokens through signer authorization
 *
 * Permission description:
 * - Signer: Only responsible for signature verification of user withdrawal requests, no other on-chain permissions
 * - Owner/Admin: Has maximum permissions, can manage signer, withdraw tokens, pause/unpause contract, etc.
 */
contract WithdrawalContract is Ownable, EIP712, ReentrancyGuard, Pausable {
    using SafeERC20 for IERC20;

    // Signer address - only used for verifying user withdrawal signatures
    address private _signer;

    // Used nonces to prevent replay attacks (managed per user)
    mapping(address => mapping(uint256 => bool)) public userNonces;

    // Event definitions
    event Withdrawn(
        address indexed user,
        address indexed token,
        uint256 amount,
        uint256 nonce,
        uint256 deadline
    );
    event SignerChanged(address indexed oldSigner, address indexed newSigner);
    event AdminWithdraw(address indexed token, address indexed to, uint256 amount);
    event EmergencyPaused(address indexed by);
    event EmergencyUnpaused(address indexed by);

    // Error definitions
    error InvalidAmount();
    error InvalidSignature();
    error NonceAlreadyUsed();
    error DeadlineExpired();
    error InsufficientBalance();
    error InvalidAddress();

    /**
     * @dev Constructor
     * @param initialSigner Initial signer admin address
     */
    constructor(
        address initialSigner
    ) Ownable(msg.sender) EIP712("WithdrawalContract", "1") {
        if (initialSigner == address(0)) revert InvalidAddress();
        _signer = initialSigner;
    }

    /**
     * @dev User withdraws tokens (requires signer signature authorization)
     * @param token Token address to withdraw
     * @param amount Amount to withdraw
     * @param nonce Anti-replay nonce (independent per user)
     * @param deadline Signature expiration deadline (Unix timestamp)
     * @param signature Signer's signature
     */
    function withdraw(
        address token,
        uint256 amount,
        uint256 nonce,
        uint256 deadline,
        bytes calldata signature
    ) external nonReentrant whenNotPaused {
        if (token == address(0)) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();
        if (deadline <= block.timestamp) revert DeadlineExpired();
        if (userNonces[msg.sender][nonce]) revert NonceAlreadyUsed();

        // Verify signature
        bytes32 digest = _hashTypedDataV4(
            keccak256(
                abi.encode(
                    keccak256("Withdraw(address user,address token,uint256 amount,uint256 nonce,uint256 deadline)"),
                    msg.sender,
                    token,
                    amount,
                    nonce,
                    deadline
                )
            )
        );

        if (ECDSA.recover(digest, signature) != _signer) {
            revert InvalidSignature();
        }

        // Mark nonce as used
        userNonces[msg.sender][nonce] = true;

        // Check contract balance
        IERC20 tokenContract = IERC20(token);
        uint256 contractBalance = tokenContract.balanceOf(address(this));
        if (contractBalance < amount) revert InsufficientBalance();

        // Transfer tokens
        tokenContract.safeTransfer(msg.sender, amount);

        emit Withdrawn(msg.sender, token, amount, nonce, deadline);
    }

    /**
     * @dev Admin withdraws tokens from contract
     * @notice Admin can directly transfer to contract address when depositing, no function call needed
     * @param token Token address
     * @param to Recipient address
     * @param amount Amount to withdraw
     */
    function adminWithdraw(
        address token,
        address to,
        uint256 amount
    ) external onlyOwner nonReentrant {
        if (token == address(0)) revert InvalidAddress();
        if (to == address(0)) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();

        IERC20(token).safeTransfer(to, amount);
        emit AdminWithdraw(token, to, amount);
    }

    /**
     * @dev Change signer (only admin can call)
     * @param newSigner New signer address
     */
    function setSigner(address newSigner) external onlyOwner {
        if (newSigner == address(0)) revert InvalidAddress();

        address oldSigner = _signer;
        _signer = newSigner;

        emit SignerChanged(oldSigner, newSigner);
    }

    /**
     * @dev Get current signer address
     */
    function getSigner() external view returns (address) {
        return _signer;
    }

    /**
     * @dev Get current admin address
     */
    function getAdmin() external view returns (address) {
        return owner();
    }

    /**
     * @dev Get balance of specified token in contract
     * @param token Token address
     */
    function getTokenBalance(address token) external view returns (uint256) {
        return IERC20(token).balanceOf(address(this));
    }

    /**
     * @dev Check if user's nonce has been used
     * @param user User address
     * @param nonce Nonce value
     */
    function isNonceUsed(address user, uint256 nonce) external view returns (bool) {
        return userNonces[user][nonce];
    }

    /**
     * @dev Emergency pause contract (only admin can call)
     * @notice After pausing, regular users cannot withdraw tokens, but admin can still operate
     */
    function pause() external onlyOwner {
        _pause();
        emit EmergencyPaused(msg.sender);
    }

    /**
     * @dev Unpause contract (only admin can call)
     */
    function unpause() external onlyOwner {
        _unpause();
        emit EmergencyUnpaused(msg.sender);
    }
}
