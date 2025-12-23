## Project Name (Floa)

Floa is an AI-driven avatar creation and interaction platform built on blockchain technology. Users can create, customize, and interact with AI avatars, generate videos, and manage digital content through secure smart contracts.

## Technology Stack
- **Frontend**: [React] + [wagmi]  
- **Blockchain**: BNB Smart Chain
- **Smart Contracts**: Solidity ^0.8.29
- **Security**: OpenZeppelin libraries (EIP-712 signatures, ReentrancyGuard, Ownable, Pausable)
- **Development**: Hardhat

## Supported Networks
- **BNB Smart Chain Mainnet** (Chain ID: 56)
- **OPBNB Testnet** (Chain ID: 5611)

## Contract Addresses (OPBNB Testnet )
| Network  | Core Contract | Token Contract | Vault |
|----------|---------------|----------------|-----------------------------------------|
| InteractionContract | 0xb6fD5BD44457643cC739197D366334EB92Ec6c18 | - | Valut |
| AvatarManagementContract | 0x5eF3a3F82cDb5c712753Da83c94eA41764f48bC3 | - | Vault |
| WithdrawalContract | 0xd28106D13154E2109102D726c074621dC22331E2 | - | Vault |

## Contract Addresses (BNB Mainnet )
| Network  | Core Contract | Token Contract | Vault |
|----------|---------------|----------------|-----------------------------------------|
| InteractionContract | 0xc7757Ff260cA6fe5709E91e9fCE55Be8c92935Be | - | Valut |
| AvatarManagementContract | 0xDf618A423e3EC6b02Ac2c155613052dDc421a7f2 | - | Vault |
| WithdrawalContract | 0xd50C2D64AD9e654320E131C70C61264177A76238 | - | Vault |

## Smart Contracts

### 1. InteractionContract
Main contract for user interactions with avatars and platform features.

**Key Features:**
- Training Ticket Purchase - Buy training tickets with token burning and referral rewards
- Avatar Creation - Create new AI avatars with payment
- Avatar Upgrade - Upgrade existing avatars to higher levels
- Slot Management - Add slots to avatars for content storage
- Video Generation - Generate videos using native tokens
- Chat Video Generation - Generate chat-based videos

**Token Economics:**
- Training Ticket Burn: 90% (configurable)
- Referral Rewards: 5% (configurable)
- Burn Address: 0x000000000000000000000000000000000000dEaD

**Security:**
- EIP-712 standard signatures for all operations
- Per-user nonce management to prevent replay attacks
- ReentrancyGuard protection
- Owner-controlled configuration

### 2. AvatarManagementContract
Dedicated contract for avatar management and customization.

**Key Features:**
- Avatar Certification - Certify avatars for official verification
- Avatar Renaming - Change avatar names
- Voice Model Changes - Switch between different voice models
- Slot Deletion - Remove avatar slots

**Security:**
- EIP-712 signature verification for all operations
- Nonce-based replay attack prevention
- ReentrancyGuard on all state-changing functions

### 3. WithdrawalContract
Secure withdrawal system for users to claim tokens.

**Key Features:**
- Signature-based Withdrawals - Users withdraw tokens with signer authorization
- Deadline Management - Time-limited withdrawal signatures
- Emergency Pause - Admin can pause withdrawals in emergencies
- Nonce Tracking - Prevents replay attacks per user

**Security:**
- EIP-712 signature verification with deadline
- Pausable functionality for emergency situations
- Balance verification before transfers
- ReentrancyGuard protection

## Architecture Highlights

**Signature Verification:**
All contracts use EIP-712 standard for typed structured data hashing and signing, providing enhanced security and better UX for wallet interactions.

**Access Control:**
- Owner/Admin: Full contract management capabilities
- Signer: Authorized to sign user action requests (read-only verification role)
- Users: Can perform actions with valid signatures

**Token Support:**
- Configurable ERC20 token (Token A) for most operations
- Native token support for video generation features

## Security Features
- **EIP-712 Standard**: Type-safe signature verification
- **Nonce Management**: Per-user nonce tracking prevents replay attacks
- **ReentrancyGuard**: Protection against reentrancy attacks on all critical functions
- **Pausable**: Emergency pause functionality in withdrawal contract
- **SafeERC20**: Safe token transfer operations
- **Custom Errors**: Gas-efficient error handling